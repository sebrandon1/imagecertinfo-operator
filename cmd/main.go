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

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"strings"
	"time"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	apimachineryvalidation "k8s.io/apimachinery/pkg/util/validation"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	quaylib "github.com/sebrandon1/go-quay/lib"
	"github.com/sebrandon1/go-toolbox/confkit"
	securityv1alpha1 "github.com/sebrandon1/imagecertinfo-operator/api/v1alpha1"
	"github.com/sebrandon1/imagecertinfo-operator/internal/controller"
	"github.com/sebrandon1/imagecertinfo-operator/internal/version"
	"github.com/sebrandon1/imagecertinfo-operator/pkg/dockerhub"
	"github.com/sebrandon1/imagecertinfo-operator/pkg/ghcr"
	"github.com/sebrandon1/imagecertinfo-operator/pkg/pyxis"
	"github.com/sebrandon1/imagecertinfo-operator/pkg/secrets"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(securityv1alpha1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

// buildTLSOpts returns the TLS modifiers applied to the manager's webhook and
// metrics servers. The only modifier disables HTTP/2, which avoids the Stream
// Cancellation and Rapid Reset CVEs (GHSA-qppj-fm5r-hxr3, GHSA-4374-p667-p6c8).
// MinVersion, CurvePreferences and CipherSuites are deliberately left at Go's
// defaults so post-quantum key exchange stays enabled.
func buildTLSOpts(enableHTTP2 bool) []func(*tls.Config) {
	if enableHTTP2 {
		return nil
	}
	return []func(*tls.Config){
		func(c *tls.Config) {
			setupLog.Info("disabling http/2")
			c.NextProtos = []string{"http/1.1"}
		},
	}
}

// nolint:gocyclo
func main() {
	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool

	// Pyxis configuration flags
	var pyxisEnabled bool
	var pyxisBaseURL string
	var pyxisAPIKey string
	var watchNamespacesCSV string
	var cleanupInterval time.Duration
	var orphanRetention time.Duration
	var enrichmentWorkers int
	var pyxisCacheTTL time.Duration
	var pyxisCacheMaxEntries int
	var pyxisRateLimit float64
	var pyxisRateBurst int
	var pyxisRefreshInterval time.Duration

	// Docker Hub configuration flags
	var dockerHubEnabled bool
	var dockerHubCacheTTL time.Duration
	var dockerHubCacheMaxEntries int
	var dockerHubRateLimit float64
	var dockerHubRateBurst int

	// GitHub Container Registry configuration flags
	var ghcrEnabled bool
	var githubToken string
	var githubTokenSecretName string
	var githubTokenSecretNamespace string
	var githubTokenSecretKey string

	// Quay.io configuration flags
	var quayEnabled bool
	var quayCacheTTL time.Duration
	var quayRateLimit float64
	var quayRateBurst int

	// Pyxis API key secret configuration flags
	var pyxisAPIKeySecretName string
	var pyxisAPIKeySecretNamespace string
	var pyxisAPIKeySecretKey string
	var apiHealthChecks bool

	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&apiHealthChecks, "api-health-checks", true,
		"Register a named health check per enrichment API (/healthz/pyxis, /healthz/dockerhub). "+
			"These are separate from /readyz, so an upstream outage never unreadies the operator")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")

	// Pyxis flags
	flag.BoolVar(&pyxisEnabled, "pyxis-enabled", true,
		"Enable Pyxis API integration for Red Hat image certification checks (enabled by default, works without auth)")
	flag.StringVar(&pyxisBaseURL, "pyxis-base-url", pyxis.DefaultBaseURL,
		"Base URL for the Pyxis API")
	flag.StringVar(&pyxisAPIKey, "pyxis-api-key", "",
		"Optional API key for Pyxis authentication (public API works without auth, can also use PYXIS_API_KEY env var)")
	flag.StringVar(&watchNamespacesCSV, "watch-namespaces", "",
		"Comma-separated namespaces to watch (default: all namespaces). "+
			"Pods and ImageCertificationInfo resources outside the list are ignored")
	flag.DurationVar(&cleanupInterval, "cleanup-interval", 5*time.Minute,
		"Interval for cleaning up stale pod references (must be greater than zero)")
	flag.DurationVar(&orphanRetention, "orphan-retention", 0,
		"Delete ImageCertificationInfo resources that have had no pod reference for this long "+
			"(0 disables deletion, the default)")
	flag.IntVar(&enrichmentWorkers, "enrichment-workers", controller.DefaultEnrichmentWorkers,
		"Number of concurrent workers enriching newly discovered images (default 4)")
	flag.DurationVar(&pyxisCacheTTL, "pyxis-cache-ttl", pyxis.DefaultCacheTTL,
		"TTL for cached Pyxis API responses (must be > 0; use --pyxis-enabled=false to disable enrichment)")
	flag.IntVar(&pyxisCacheMaxEntries, "pyxis-cache-max-entries", pyxis.DefaultCacheMaxEntries,
		"Maximum number of cached Pyxis responses (0 or less for unlimited, default 10000)")
	flag.Float64Var(&pyxisRateLimit, "pyxis-rate-limit", pyxis.DefaultRateLimit,
		"Rate limit for Pyxis API requests per second (default 10)")
	flag.IntVar(&pyxisRateBurst, "pyxis-rate-burst", pyxis.DefaultRateBurst,
		"Burst size for Pyxis API rate limiting (default 20)")
	flag.DurationVar(&pyxisRefreshInterval, "pyxis-refresh-interval", 24*time.Hour,
		"Interval for periodic enrichment of Red Hat, Docker Hub, and Quay.io images (0 to disable, default 24h)")

	// Docker Hub flags
	flag.BoolVar(&dockerHubEnabled, "dockerhub-enabled", true,
		"Enable Docker Hub metadata enrichment for docker.io images")
	flag.DurationVar(&dockerHubCacheTTL, "dockerhub-cache-ttl", dockerhub.DefaultCacheTTL,
		"TTL for cached Docker Hub API responses (must be > 0; use --dockerhub-enabled=false to disable enrichment)")
	flag.IntVar(&dockerHubCacheMaxEntries, "dockerhub-cache-max-entries", dockerhub.DefaultCacheMaxEntries,
		"Maximum number of cached Docker Hub responses (0 or less for unlimited, default 10000)")
	flag.Float64Var(&dockerHubRateLimit, "dockerhub-rate-limit", dockerhub.DefaultRateLimit,
		"Rate limit for Docker Hub API requests per second (default 5)")
	flag.IntVar(&dockerHubRateBurst, "dockerhub-rate-burst", dockerhub.DefaultRateBurst,
		"Burst size for Docker Hub API rate limiting (default 10)")

	// Quay.io flags
	flag.BoolVar(&quayEnabled, "quay-enabled", true,
		"Enable Quay.io metadata enrichment for quay.io images")
	flag.DurationVar(&quayCacheTTL, "quay-cache-ttl", quaylib.DefaultCacheTTL,
		"TTL for cached Quay.io API responses (must be > 0; use --quay-enabled=false to disable enrichment)")
	flag.Float64Var(&quayRateLimit, "quay-rate-limit", quaylib.DefaultRateLimit,
		"Rate limit for Quay.io API requests per second (default 5)")
	flag.IntVar(&quayRateBurst, "quay-rate-burst", quaylib.DefaultRateBurst,
		"Burst size for Quay.io API rate limiting (default 10)")

	// GitHub Container Registry flags. Opt-in, because every package endpoint
	// requires a token even for public packages.
	flag.BoolVar(&ghcrEnabled, "ghcr-enabled", false,
		"Enable GitHub Container Registry enrichment for ghcr.io images "+
			"(requires --github-token, GITHUB_TOKEN, or --github-token-secret-name)")
	flag.StringVar(&githubToken, "github-token", "",
		"GitHub token used for ghcr.io package lookups (can also use GITHUB_TOKEN env var)")
	flag.StringVar(&githubTokenSecretName, "github-token-secret-name", "",
		"Name of the Kubernetes Secret containing the GitHub token")
	flag.StringVar(&githubTokenSecretNamespace, "github-token-secret-namespace", "",
		"Namespace of the Kubernetes Secret containing the GitHub token (defaults to POD_NAMESPACE env var)")
	flag.StringVar(&githubTokenSecretKey, "github-token-secret-key", "token",
		"Key within the Secret that contains the GitHub token (default: token)")

	// Pyxis API key secret flags
	flag.StringVar(&pyxisAPIKeySecretName, "pyxis-api-key-secret-name", "",
		"Name of the Kubernetes Secret containing the Pyxis API key")
	flag.StringVar(&pyxisAPIKeySecretNamespace, "pyxis-api-key-secret-namespace", "",
		"Namespace of the Kubernetes Secret containing the Pyxis API key (defaults to POD_NAMESPACE env var)")
	flag.StringVar(&pyxisAPIKeySecretKey, "pyxis-api-key-secret-key", "api-key",
		"Key within the Secret that contains the Pyxis API key (default: api-key)")

	// Production logging by default: JSON output without stack traces on every
	// warning, which is what log pipelines expect. `make run` passes
	// --zap-devel=true for human-readable local output.
	opts := zap.Options{
		Development: false,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	if err := validateIntervals(
		cleanupInterval, pyxisCacheTTL, dockerHubCacheTTL, quayCacheTTL, pyxisRefreshInterval,
	); err != nil {
		setupLog.Error(err, "invalid interval flag")
		os.Exit(1)
	}

	// Priority order for Pyxis API key: flag > env var > Secret
	// Check for API key in environment variable if not set via flag
	if pyxisAPIKey == "" {
		pyxisAPIKey = confkit.EnvString("PYXIS_API_KEY", "")
	}

	// Determine secret namespace from flag or POD_NAMESPACE env var
	if pyxisAPIKeySecretNamespace == "" {
		pyxisAPIKeySecretNamespace = confkit.EnvString("POD_NAMESPACE", "")
	}

	// Same priority order for the GitHub token: flag > env var > Secret.
	if githubToken == "" {
		githubToken = confkit.EnvString("GITHUB_TOKEN", "")
	}
	if githubTokenSecretNamespace == "" {
		githubTokenSecretNamespace = confkit.EnvString("POD_NAMESPACE", "")
	}
	githubTokenSecret := secretRef{
		Namespace: githubTokenSecretNamespace,
		Name:      githubTokenSecretName,
		Key:       githubTokenSecretKey,
	}

	tlsOpts := buildTLSOpts(enableHTTP2)

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts
	webhookServerOptions := webhook.Options{
		TLSOpts: webhookTLSOpts,
	}

	if len(webhookCertPath) > 0 {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName, "webhook-cert-key", webhookCertKey)

		webhookServerOptions.CertDir = webhookCertPath
		webhookServerOptions.CertName = webhookCertName
		webhookServerOptions.KeyName = webhookCertKey
	}

	webhookServer := webhook.NewServer(webhookServerOptions)

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.23.0/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.23.0/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// If the certificate is not specified, controller-runtime will automatically
	// generate self-signed certificates for the metrics server. While convenient for development and testing,
	// this setup is not recommended for production.
	//
	// TODO(user): If you enable certManager, uncomment the following lines:
	// - [METRICS-WITH-CERTS] at config/default/kustomization.yaml to generate and use certificates
	// managed by cert-manager for the metrics server.
	// - [PROMETHEUS-WITH-CERTS] at config/prometheus/kustomization.yaml for TLS certification.
	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		metricsServerOptions.CertDir = metricsCertPath
		metricsServerOptions.CertName = metricsCertName
		metricsServerOptions.KeyName = metricsCertKey
	}

	watchNamespaces, err := parseWatchNamespaces(watchNamespacesCSV)
	if err != nil {
		setupLog.Error(err, "invalid --watch-namespaces")
		os.Exit(1)
	}
	if watchNamespaces != nil {
		setupLog.Info("Watching a subset of namespaces", "namespaces", watchNamespacesCSV)
	}

	restConfig := ctrl.GetConfigOrDie()
	mgr, err := ctrl.NewManager(restConfig, ctrl.Options{
		Scheme:                 scheme,
		Cache:                  cache.Options{DefaultNamespaces: watchNamespaces},
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "61c0b778.telco.openshift.io",
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// In the default scaffold provided, the program ends immediately after
		// the manager stops, so would be fine to enable this option. However,
		// if you are doing or is intended to do any operation such as perform cleanups
		// after the manager stops then its usage might be unsafe.
		// LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	// One Secret reader serves every Secret-backed credential, and is kept so
	// those credentials can be re-read when they rotate.
	var secretReader *secrets.SecretReader
	sharedSecretReader := func() *secrets.SecretReader {
		if secretReader == nil {
			secretClient, err := client.New(restConfig, client.Options{Scheme: scheme})
			if err != nil {
				setupLog.Error(err, "unable to create client for reading secret")
				os.Exit(1)
			}
			secretReader = secrets.NewSecretReader(secretClient)
		}

		return secretReader
	}
	var apiKeyFromSecret bool

	// Read Pyxis API key from Secret if not already set and secret name is provided
	if pyxisAPIKey == "" && pyxisAPIKeySecretName != "" {
		setupLog.Info("Reading Pyxis API key from Secret",
			"secretName", pyxisAPIKeySecretName,
			"secretNamespace", pyxisAPIKeySecretNamespace,
			"secretKey", pyxisAPIKeySecretKey)

		apiKey, err := sharedSecretReader().ReadAPIKey(
			context.Background(),
			pyxisAPIKeySecretNamespace,
			pyxisAPIKeySecretName,
			pyxisAPIKeySecretKey,
		)
		if err != nil {
			if apierrors.IsForbidden(err) {
				// The shipped Role grants get on one Secret name in the operator
				// namespace. Without this hint a Forbidden read looks like a
				// generic startup failure followed by CrashLoopBackOff.
				setupLog.Error(err, "failed to read Pyxis API key from Secret: RBAC denied",
					"hint", "the shipped Role only permits reading a Secret named pyxis-api-key "+
						"in the operator namespace; patch the Role's resourceNames or use --pyxis-api-key",
					"secretName", pyxisAPIKeySecretName,
					"secretNamespace", pyxisAPIKeySecretNamespace)
			} else {
				setupLog.Error(err, "failed to read Pyxis API key from Secret")
			}
			os.Exit(1)
		}
		pyxisAPIKey = apiKey
		apiKeyFromSecret = true
		setupLog.Info("Successfully read Pyxis API key from Secret")
	}

	// Initialize Pyxis client if enabled
	// The public Pyxis API works without authentication for read-only queries
	var pyxisClient pyxis.Client
	var pyxisBaseClient *pyxis.HTTPClient
	if pyxisEnabled {
		setupLog.Info("Pyxis integration enabled (no auth required for public API)",
			"baseURL", pyxisBaseURL,
			"cacheTTL", pyxisCacheTTL,
			"rateLimit", pyxisRateLimit,
			"rateBurst", pyxisRateBurst)
		clientOpts := []pyxis.ClientOption{
			pyxis.WithBaseURL(pyxisBaseURL),
		}
		if pyxisAPIKey != "" {
			setupLog.Info("Using API key for Pyxis authentication")
			clientOpts = append(clientOpts, pyxis.WithAPIKey(pyxisAPIKey))
		}
		pyxisBaseClient = pyxis.NewHTTPClient(clientOpts...)

		// Wrap with caching and rate limiting
		pyxisClient = pyxis.NewCachedRateLimitedClient(
			pyxisBaseClient, pyxisCacheTTL, pyxisRateLimit, pyxisRateBurst, pyxisCacheMaxEntries)
	}

	// Initialize Docker Hub client if enabled
	var dockerHubClient dockerhub.Client
	if dockerHubEnabled {
		setupLog.Info("Docker Hub integration enabled",
			"cacheTTL", dockerHubCacheTTL,
			"rateLimit", dockerHubRateLimit,
			"rateBurst", dockerHubRateBurst)
		baseDockerHubClient := dockerhub.NewHTTPClient()

		// Wrap with caching and rate limiting
		dockerHubClient = dockerhub.NewCachedRateLimitedClient(
			baseDockerHubClient, dockerHubCacheTTL, dockerHubRateLimit, dockerHubRateBurst, dockerHubCacheMaxEntries)
	}

	// Initialize the GitHub Container Registry client if enabled
	var ghcrClient ghcr.Client
	var ghcrBaseClient *ghcr.HTTPClient
	githubTokenFromSecret := false
	if ghcrEnabled {
		if githubToken == "" && githubTokenSecret.Name != "" {
			githubTokenFromSecret = true
			githubToken = readGitHubTokenSecret(sharedSecretReader(), githubTokenSecret)
		}
		if githubToken == "" {
			setupLog.Info("GHCR enrichment is enabled without a token: " +
				"GitHub rejects package lookups, so ghcr.io images stay unenriched")
		}
		setupLog.Info("GHCR integration enabled")
		ghcrBaseClient = ghcr.NewHTTPClient(githubToken)
		ghcrClient = ghcrBaseClient
	}

	// Initialize Quay.io client if enabled
	var quayClient quaylib.RepositoryReader
	if quayEnabled {
		setupLog.Info("Quay.io integration enabled",
			"cacheTTL", quayCacheTTL,
			"rateLimit", quayRateLimit,
			"rateBurst", quayRateBurst)
		baseQuayClient, err := quaylib.NewClient("")
		if err != nil {
			setupLog.Error(err, "unable to create Quay.io client")
			os.Exit(1)
		}

		quayClient = quaylib.NewCachedRateLimitedClient(baseQuayClient, quayCacheTTL, quayRateLimit, quayRateBurst)
	}

	// Set up the Pod controller
	podReconciler := &controller.PodReconciler{
		Client:          mgr.GetClient(),
		Scheme:          mgr.GetScheme(),
		PyxisClient:     pyxisClient,
		DockerHubClient: dockerHubClient,
		QuayClient:      quayClient,
		GHCRClient:      ghcrClient,
		Recorder:        mgr.GetEventRecorderFor("imagecertinfo-controller"), //nolint:staticcheck
		OrphanRetention: orphanRetention,
	}

	if err = podReconciler.SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Pod")
		os.Exit(1)
	}

	// Start the cleanup loop for stale pod references as a manager Runnable, so
	// it runs only on the leader and stops with the manager.
	ctx := ctrl.SetupSignalHandler()
	addRunnable(mgr, "cleanup loop", func(ctx context.Context) error {
		return podReconciler.StartCleanupLoop(ctx, cleanupInterval)
	})

	// Start the bounded enrichment worker pool that the reconciler feeds.
	if err := podReconciler.SetupEnrichmentWorkers(mgr, enrichmentWorkers); err != nil {
		setupLog.Error(err, "unable to set up enrichment workers")
		os.Exit(1)
	}

	// Start cache cleanup loops if using cached clients. A client that is not
	// cache-wrapped is reported instead of being skipped silently, so an
	// operator can tell that caching is inactive.
	if !addCacheCleanup(mgr, pyxisClient, pyxisCacheTTL/2) && pyxisClient != nil {
		setupLog.Info("Pyxis client is not cache-wrapped, cache cleanup is inactive")
	}
	if !addCacheCleanup(mgr, dockerHubClient, dockerHubCacheTTL/2) && dockerHubClient != nil {
		setupLog.Info("Docker Hub client is not cache-wrapped, cache cleanup is inactive")
	}
	if !addCacheCleanup(mgr, quayClient, quayCacheTTL/2) && quayClient != nil {
		setupLog.Info("Quay.io client is not cache-wrapped, cache cleanup is inactive")
	}

	// Start the periodic refresh loop. It refreshes CRs for every registry, so
	// it runs whenever any enrichment client is enabled, not just Pyxis.
	if refreshLoopEnabled(pyxisRefreshInterval, pyxisClient, dockerHubClient, quayClient, ghcrClient) {
		setupLog.Info("Starting periodic refresh loop", "interval", pyxisRefreshInterval,
			"pyxis", pyxisClient != nil, "dockerhub", dockerHubClient != nil,
			"quay", quayClient != nil, "ghcr", ghcrClient != nil)
		addRunnable(mgr, "refresh loop", func(ctx context.Context) error {
			return podReconciler.StartRefreshLoop(ctx, pyxisRefreshInterval)
		})
	}

	// Re-read a Secret-backed API key so a rotated credential takes effect
	// without a restart. The loop runs only on the leader, which is the replica
	// that performs enrichment, and reads once on start so a failover picks up
	// any rotation that happened in the meantime.
	if apiKeyFromSecret && pyxisBaseClient != nil && pyxisRefreshInterval > 0 {
		rotation := secrets.KeyRotation{
			Namespace:  pyxisAPIKeySecretNamespace,
			SecretName: pyxisAPIKeySecretName,
			SecretKey:  pyxisAPIKeySecretKey,
			Interval:   pyxisRefreshInterval,
			Initial:    pyxisAPIKey,
			OnRotate: func(apiKey string) {
				pyxisBaseClient.SetAPIKey(apiKey)
				// Never log the key itself, or its length.
				setupLog.Info("Pyxis API key rotated from Secret",
					"secretName", pyxisAPIKeySecretName,
					"secretNamespace", pyxisAPIKeySecretNamespace)
			},
		}
		setupLog.Info("Re-reading Pyxis API key Secret for rotation",
			"secretName", pyxisAPIKeySecretName,
			"secretNamespace", pyxisAPIKeySecretNamespace,
			"interval", pyxisRefreshInterval)
		addRunnable(mgr, "pyxis api key rotation", func(ctx context.Context) error {
			return secretReader.StartRotationLoop(ctx, rotation)
		})
	}

	// The GitHub token Secret rotates the same way. The loop also runs when the
	// startup read failed, so a Secret created later is picked up.
	if githubTokenFromSecret && pyxisRefreshInterval > 0 {
		setupLog.Info("Re-reading GitHub token Secret for rotation",
			"secretName", githubTokenSecret.Name,
			"secretNamespace", githubTokenSecret.Namespace,
			"interval", pyxisRefreshInterval)
		rotation := githubTokenRotation(ghcrBaseClient, githubTokenSecret, pyxisRefreshInterval)
		addRunnable(mgr, "github token rotation", func(ctx context.Context) error {
			return secretReader.StartRotationLoop(ctx, rotation)
		})
	}

	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	// Named per-API checks answer "can this pod reach Pyxis / Docker Hub?" at
	// /healthz/<name>. controller-runtime also folds them into the aggregate
	// /healthz, so the liveness probe targets /healthz/ping instead: an upstream
	// outage must not unready or restart the operator. Quay has no health
	// method in its client library.
	if apiHealthChecks {
		if err := addAPIChecks(mgr,
			namedClient{name: "pyxis", client: pyxisClient},
			namedClient{name: "dockerhub", client: dockerHubClient},
		); err != nil {
			setupLog.Error(err, "unable to set up API health checks")
			os.Exit(1)
		}
	}

	setupLog.Info("starting manager", "version", version.Version)
	if err := mgr.Start(ctx); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}

// addRunnable registers a manager Runnable, exiting if registration fails. A
// plain RunnableFunc joins the leader-election group, so periodic work that
// writes CR status runs on one replica only.
// secretRef names one key in one Secret.
type secretRef struct {
	Namespace string
	Name      string
	Key       string
}

// readGitHubTokenSecret reads the GitHub token from its Secret. Unlike the Pyxis
// key, a failure is not fatal: GHCR enrichment already runs without a token,
// and the rotation loop picks the token up once the Secret becomes readable.
func readGitHubTokenSecret(reader *secrets.SecretReader, ref secretRef) string {
	setupLog.Info("Reading GitHub token from Secret",
		"secretName", ref.Name, "secretNamespace", ref.Namespace, "secretKey", ref.Key)

	token, err := reader.ReadAPIKey(context.Background(), ref.Namespace, ref.Name, ref.Key)
	if err != nil {
		if apierrors.IsForbidden(err) {
			setupLog.Error(err, "failed to read GitHub token from Secret: RBAC denied",
				"hint", "the shipped Role only permits reading Secrets named pyxis-api-key and github-token "+
					"in the operator namespace; patch the Role's resourceNames or use --github-token",
				"secretName", ref.Name, "secretNamespace", ref.Namespace)
		} else {
			setupLog.Error(err, "failed to read GitHub token from Secret; continuing without a token",
				"secretName", ref.Name, "secretNamespace", ref.Namespace)
		}

		return ""
	}

	setupLog.Info("Successfully read GitHub token from Secret")

	return token
}

// githubTokenRotation re-reads the GitHub token Secret every interval and
// hands a changed token to the GHCR client.
func githubTokenRotation(ghcrClient *ghcr.HTTPClient, ref secretRef, interval time.Duration) secrets.KeyRotation {
	return secrets.KeyRotation{
		Namespace:  ref.Namespace,
		SecretName: ref.Name,
		SecretKey:  ref.Key,
		Interval:   interval,
		Initial:    ghcrClient.Token(),
		OnRotate: func(token string) {
			ghcrClient.SetToken(token)
			// Never log the token itself, or its length.
			setupLog.Info("GitHub token rotated from Secret",
				"secretName", ref.Name, "secretNamespace", ref.Namespace)
		},
	}
}

func addRunnable(mgr ctrl.Manager, what string, run manager.RunnableFunc) {
	if err := mgr.Add(run); err != nil {
		setupLog.Error(err, "unable to add runnable to the manager", "runnable", what)
		os.Exit(1)
	}
}

// cacheCleanupStarter is implemented by cached clients that can prune expired
// entries on a timer.
type cacheCleanupStarter interface {
	StartCleanupLoop(ctx context.Context, interval time.Duration)
}

// cacheCleanupRunnable runs a cached client's prune loop under the manager.
// Cache state is local to the replica, so pruning does not need leader
// election; every replica prunes its own cache.
type cacheCleanupRunnable struct {
	starter  cacheCleanupStarter
	interval time.Duration
}

// Start implements manager.Runnable. StartCleanupLoop already returns once it
// has spawned its loop, so this waits for shutdown to keep the runnable alive.
func (c cacheCleanupRunnable) Start(ctx context.Context) error {
	c.starter.StartCleanupLoop(ctx, c.interval)
	<-ctx.Done()

	return nil
}

// NeedLeaderElection implements manager.LeaderElectionRunnable.
func (c cacheCleanupRunnable) NeedLeaderElection() bool {
	return false
}

// cacheCleanupRunnableFor returns the runnable that prunes a cache-wrapped
// client, reporting whether the client supports cleanup at all.
func cacheCleanupRunnableFor(c any, interval time.Duration) (cacheCleanupRunnable, bool) {
	if c == nil {
		return cacheCleanupRunnable{}, false
	}

	starter, ok := c.(cacheCleanupStarter)
	if !ok {
		return cacheCleanupRunnable{}, false
	}

	return cacheCleanupRunnable{starter: starter, interval: interval}, true
}

// refreshLoopEnabled reports whether the periodic refresh loop should run. The
// loop refreshes Red Hat, Docker Hub and Quay.io CRs, so a single enabled
// enrichment client is enough; gating it on Pyxis alone would silently stop
// refreshing the other registries when Pyxis is disabled.
func refreshLoopEnabled(interval time.Duration, clients ...any) bool {
	if interval <= 0 {
		return false
	}

	for _, c := range clients {
		if c != nil {
			return true
		}
	}

	return false
}

// validateIntervals rejects flag values that would panic a periodic loop.
// time.NewTicker panics on a non-positive duration, and the cache loops derive
// their interval as cacheTTL/2, which truncates a sub-2ns TTL to zero. The
// refresh interval is allowed to be zero (disabled); a negative one is not.
func validateIntervals(cleanup, pyxisTTL, dockerHubTTL, quayTTL, refresh time.Duration) error {
	checks := []struct {
		name  string
		value time.Duration
	}{
		{"--cleanup-interval", cleanup},
		{"--pyxis-cache-ttl", pyxisTTL},
		{"--dockerhub-cache-ttl", dockerHubTTL},
		{"--quay-cache-ttl", quayTTL},
	}
	for _, check := range checks {
		if check.value <= 0 {
			return fmt.Errorf("%s must be greater than zero, got %s", check.name, check.value)
		}
	}

	if refresh < 0 {
		return fmt.Errorf("--pyxis-refresh-interval must not be negative, got %s", refresh)
	}

	return nil
}

// addCacheCleanup registers the periodic cache cleanup loop for a cache-wrapped
// client and reports whether the client supported it.
func addCacheCleanup(mgr ctrl.Manager, c any, interval time.Duration) bool {
	runnable, ok := cacheCleanupRunnableFor(c, interval)
	if !ok {
		return false
	}

	if err := mgr.Add(runnable); err != nil {
		setupLog.Error(err, "unable to add cache cleanup loop to the manager")

		return false
	}

	return true
}

// parseWatchNamespaces turns the comma-separated --watch-namespaces value into
// the controller-runtime cache config. An empty value returns nil, which makes
// the manager watch every namespace, preserving the default behavior.
func parseWatchNamespaces(csv string) (map[string]cache.Config, error) {
	namespaces := make(map[string]cache.Config)

	for raw := range strings.SplitSeq(csv, ",") {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}

		if errs := apimachineryvalidation.IsDNS1123Label(name); len(errs) > 0 {
			return nil, fmt.Errorf("invalid namespace %q: %s", name, strings.Join(errs, ", "))
		}

		namespaces[name] = cache.Config{}
	}

	if len(namespaces) == 0 {
		return nil, nil
	}

	return namespaces, nil
}

// apiHealthChecker is implemented by enrichment clients that can report
// whether their upstream API is reachable.
type apiHealthChecker interface {
	IsHealthy(ctx context.Context) bool
}

// namedClient pairs a health-check name with the client that backs it.
type namedClient struct {
	name   string
	client any
}

// namedCheck is a health check ready to be registered under a name.
type namedCheck struct {
	name  string
	check healthz.Checker
}

// apiHealthChecks builds one named check per enrichment client that implements
// IsHealthy. Clients that are nil, or that do not expose a health method, are
// skipped rather than failing startup.
func apiHealthChecks(clients ...namedClient) []namedCheck {
	checks := make([]namedCheck, 0, len(clients))

	for _, entry := range clients {
		if isNilClient(entry.client) {
			continue
		}

		checker, ok := entry.client.(apiHealthChecker)
		if !ok {
			continue
		}

		checks = append(checks, namedCheck{name: entry.name, check: apiHealthCheck(entry.name, checker)})
	}

	return checks
}

// apiHealthCheck adapts a boolean API probe to the healthz.Check signature.
func apiHealthCheck(name string, checker apiHealthChecker) healthz.Checker {
	return func(req *http.Request) error {
		if !checker.IsHealthy(req.Context()) {
			return fmt.Errorf("%s API is not reachable", name)
		}

		return nil
	}
}

// addAPIChecks registers the named per-API health checks on the manager.
func addAPIChecks(mgr ctrl.Manager, clients ...namedClient) error {
	var errs []error

	for _, check := range apiHealthChecks(clients...) {
		if err := mgr.AddHealthzCheck(check.name, check.check); err != nil {
			errs = append(errs, fmt.Errorf("add %s health check: %w", check.name, err))
		}
	}

	return errors.Join(errs...)
}

// isNilClient reports whether a client is absent, including a typed nil pointer
// stored in an interface, which would otherwise pass the type assertion and
// panic when its method is called.
func isNilClient(c any) bool {
	if c == nil {
		return true
	}

	v := reflect.ValueOf(c)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}
