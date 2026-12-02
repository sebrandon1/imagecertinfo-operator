/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package ghcr reads GitHub Container Registry package metadata from the GitHub
// REST API.
//
// Unlike the Pyxis and Docker Hub clients there is no cache or rate limiter: the
// reconciler only enriches an image when it is first discovered and then on the
// refresh interval, and GitHub's own limits are expressed per token rather than
// per second.
package ghcr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/sebrandon1/go-toolbox/httpx"
)

const (
	// DefaultBaseURL is the GitHub REST API base URL.
	DefaultBaseURL = "https://api.github.com"
	// DefaultTimeout caps a whole request.
	DefaultTimeout = 30 * time.Second
	// apiVersion is the pinned GitHub REST API version.
	apiVersion = "2022-11-28"
)

// PackageInfo is the subset of the GitHub package metadata the operator keeps.
type PackageInfo struct {
	Owner        string
	Name         string
	Visibility   string
	VersionCount int
	CreatedAt    time.Time
	UpdatedAt    time.Time
	HTMLURL      string
}

// Client reads container package metadata.
type Client interface {
	// GetPackage returns metadata for owner/name. A package that does not exist
	// returns ErrNotFound.
	GetPackage(ctx context.Context, owner, name string) (*PackageInfo, error)
	// IsHealthy checks that the GitHub API is reachable.
	IsHealthy(ctx context.Context) bool
}

// ErrNotFound reports a package that GitHub does not know about.
var ErrNotFound = errors.New("package not found")

// ErrUnauthorized reports a request GitHub rejected for missing or bad
// credentials. Every package endpoint requires a token, even for public
// packages, so this is the expected result of running without one.
var ErrUnauthorized = errors.New("github api rejected the credentials")

// ErrRateLimited reports a request GitHub refused because the token's primary
// or secondary rate limit is used up. Unlike ErrUnauthorized it clears on its
// own once the limit window resets.
var ErrRateLimited = errors.New("github api rate limit exceeded")

// HTTPClient implements Client against the GitHub REST API.
type HTTPClient struct {
	httpClient *httpx.Client

	tokenMu sync.RWMutex
	token   string
}

// NewHTTPClient builds a client. An empty token is allowed: every package
// endpoint then answers 401, which the reconciler treats as "no enrichment".
func NewHTTPClient(token string) *HTTPClient {
	client := &HTTPClient{token: token}
	client.httpClient = httpx.NewClient(httpx.Options{
		BaseURL: DefaultBaseURL,
		Timeout: DefaultTimeout,
		Headers: http.Header{
			"Accept":               {"application/vnd.github+json"},
			"X-GitHub-Api-Version": {apiVersion},
		},
	})
	client.httpClient.SetHeaders = client.applyAuthHeader

	return client
}

// SetToken replaces the token used for subsequent requests, so a rotated
// Secret takes effect without a restart. An empty value removes the header. It
// is safe to call while requests are in flight.
func (c *HTTPClient) SetToken(token string) {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()

	c.token = token
}

// Token reports the token currently in use.
func (c *HTTPClient) Token() string {
	c.tokenMu.RLock()
	defer c.tokenMu.RUnlock()

	return c.token
}

// applyAuthHeader writes the current token onto a request. httpx calls it for
// every request after the static headers are applied.
func (c *HTTPClient) applyAuthHeader(req *http.Request) {
	token := c.Token()
	if token == "" {
		req.Header.Del("Authorization")

		return
	}

	req.Header.Set("Authorization", "Bearer "+token)
}

// packageResponse is the JSON shape of the GitHub package endpoints.
type packageResponse struct {
	Name         string    `json:"name"`
	Visibility   string    `json:"visibility"`
	VersionCount int       `json:"version_count"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	HTMLURL      string    `json:"html_url"`
}

// GetPackage reads package metadata. GitHub exposes the same package under the
// organizations and users endpoints, so both are tried and a 404 from each means
// the package does not exist.
func (c *HTTPClient) GetPackage(ctx context.Context, owner, name string) (*PackageInfo, error) {
	// Nested package names such as "team/app" must reach GitHub as one
	// escaped segment ("team%2Fapp"), so escape both path parameters.
	escOwner, escName := httpx.PathSeg(owner), httpx.PathSeg(name)
	paths := []string{
		fmt.Sprintf("/orgs/%s/packages/container/%s", escOwner, escName),
		fmt.Sprintf("/users/%s/packages/container/%s", escOwner, escName),
	}

	var lastErr error

	for _, path := range paths {
		info, err := c.getPackageAt(ctx, path)
		if err == nil {
			info.Owner = owner
			info.Name = name

			return info, nil
		}

		// Neither answer depends on the path: the /users lookup would be
		// rejected the same way, and a rate-limited retry spends more quota.
		if errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrRateLimited) {
			return nil, err
		}

		lastErr = err
	}

	if lastErr == nil {
		return nil, ErrNotFound
	}

	return nil, lastErr
}

func (c *HTTPClient) getPackageAt(ctx context.Context, path string) (*PackageInfo, error) {
	req, err := c.httpClient.NewRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("get package: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
		// Decode below.
	case http.StatusNotFound:
		return nil, ErrNotFound
	case http.StatusTooManyRequests:
		return nil, ErrRateLimited
	case http.StatusForbidden:
		if isRateLimited(resp.Header) {
			return nil, ErrRateLimited
		}

		return nil, ErrUnauthorized
	case http.StatusUnauthorized:
		return nil, ErrUnauthorized
	default:
		return nil, fmt.Errorf("github api returned %s", resp.Status)
	}

	body, err := httpx.ReadLimited(resp.Body, c.httpClient.MaxResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("read package response: %w", err)
	}

	var payload packageResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("decode package response: %w", err)
	}

	return &PackageInfo{
		Visibility:   payload.Visibility,
		VersionCount: payload.VersionCount,
		CreatedAt:    payload.CreatedAt,
		UpdatedAt:    payload.UpdatedAt,
		HTMLURL:      payload.HTMLURL,
	}, nil
}

// isRateLimited reports whether a 403 is GitHub's rate-limit answer rather than
// a credential failure. The primary limit sets X-RateLimit-Remaining to 0 and
// the secondary limit sends Retry-After; the headers are stable, the body is not.
func isRateLimited(h http.Header) bool {
	return h.Get("X-RateLimit-Remaining") == "0" || h.Get("Retry-After") != ""
}

// IsHealthy reports whether the GitHub API answers requests at all.
func (c *HTTPClient) IsHealthy(ctx context.Context) bool {
	req, err := c.httpClient.NewRequest(ctx, http.MethodGet, "/rate_limit", nil)
	if err != nil {
		return false
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()

	return resp.StatusCode == http.StatusOK
}
