package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

// newTestCertificate returns a self-signed certificate for 127.0.0.1 that the
// handshake tests can present. It is generated per test run and never trusted
// by anything outside the test process.
func newTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pqc-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating certificate: %v", err)
	}

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestBuildTLSOptsPreservesCryptoDefaults pins the policy that the manager's
// TLS modifiers only ever touch NextProtos. Setting MinVersion,
// CurvePreferences or CipherSuites here would override Go's post-quantum
// defaults.
func TestBuildTLSOptsPreservesCryptoDefaults(t *testing.T) {
	tests := []struct {
		name        string
		enableHTTP2 bool
		wantProtos  []string
	}{
		{name: "http/2 disabled", enableHTTP2: false, wantProtos: []string{"http/1.1"}},
		{name: "http/2 enabled", enableHTTP2: true, wantProtos: nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &tls.Config{}
			for _, opt := range buildTLSOpts(tc.enableHTTP2) {
				opt(cfg)
			}

			if cfg.MinVersion != 0 {
				t.Errorf("MinVersion = %#x, want 0 (Go default)", cfg.MinVersion)
			}
			if cfg.MaxVersion != 0 {
				t.Errorf("MaxVersion = %#x, want 0 (Go default)", cfg.MaxVersion)
			}
			if cfg.CurvePreferences != nil {
				t.Errorf("CurvePreferences = %v, want nil (Go default)", cfg.CurvePreferences)
			}
			if cfg.CipherSuites != nil {
				t.Errorf("CipherSuites = %v, want nil (Go default)", cfg.CipherSuites)
			}
			if len(cfg.NextProtos) != len(tc.wantProtos) {
				t.Fatalf("NextProtos = %v, want %v", cfg.NextProtos, tc.wantProtos)
			}
			for i, proto := range tc.wantProtos {
				if cfg.NextProtos[i] != proto {
					t.Errorf("NextProtos[%d] = %q, want %q", i, cfg.NextProtos[i], proto)
				}
			}
		})
	}
}

// TestPQCHandshakeNegotiatesX25519MLKEM768 performs a real TLS 1.3 handshake
// between a client using an empty tls.Config (what an httpx outbound client
// effectively uses) and a server configured the way the manager configures its
// webhook and metrics servers.
//
// The assertion deliberately depends on the GODEBUG defaults derived from the
// go.mod directive. A failure means the build lost its post-quantum defaults
// (a go directive downgrade, a "godebug tlsmlkem=0" directive, or
// GODEBUG=tlsmlkem=0). Fix that in configuration; do not pin CurvePreferences
// here.
func TestPQCHandshakeNegotiatesX25519MLKEM768(t *testing.T) {
	cert := newTestCertificate(t)

	tests := []struct {
		name        string
		enableHTTP2 bool
	}{
		{name: "http/2 disabled", enableHTTP2: false},
		{name: "http/2 enabled", enableHTTP2: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			serverCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
			for _, opt := range buildTLSOpts(tc.enableHTTP2) {
				opt(serverCfg)
			}

			listener, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
			if err != nil {
				t.Fatalf("listening: %v", err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			if tcpListener, ok := listener.(*net.TCPListener); ok {
				_ = tcpListener.SetDeadline(time.Now().Add(5 * time.Second))
			}

			type handshakeResult struct {
				version uint16
				curve   tls.CurveID
				err     error
			}
			results := make(chan handshakeResult, 1)

			go func() {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					results <- handshakeResult{err: acceptErr}
					return
				}
				defer func() { _ = conn.Close() }()

				tlsConn, ok := conn.(*tls.Conn)
				if !ok {
					results <- handshakeResult{err: errNotTLSConn}
					return
				}
				handshakeErr := tlsConn.Handshake()
				state := tlsConn.ConnectionState()
				results <- handshakeResult{version: state.Version, curve: state.CurveID, err: handshakeErr}
			}()

			dialer := &net.Dialer{Timeout: 5 * time.Second}
			clientConn, err := tls.DialWithDialer(dialer, "tcp", listener.Addr().String(), &tls.Config{
				// The listener presents a throwaway self-signed certificate.
				InsecureSkipVerify: true,
			})
			if err != nil {
				t.Fatalf("dialing: %v", err)
			}
			t.Cleanup(func() { _ = clientConn.Close() })

			var result handshakeResult
			select {
			case result = <-results:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for the server handshake")
			}

			if result.err != nil {
				t.Fatalf("server handshake: %v", result.err)
			}
			if result.version != tls.VersionTLS13 {
				t.Fatalf("negotiated TLS version %#x, want TLS 1.3", result.version)
			}
			if result.curve != tls.X25519MLKEM768 {
				t.Fatalf("negotiated key exchange %v, want tls.X25519MLKEM768", result.curve)
			}
		})
	}
}

// errNotTLSConn reports a listener that returned a non-TLS connection.
var errNotTLSConn = errors.New("listener returned a non-TLS connection")

// TestOutboundClientsDoNotOverrideTLSDefaults proves the registry clients
// inherit Go's TLS defaults. httpx clones http.DefaultTransport and applies
// only timeouts, so passing a Transport or TLSConfig (or mutating one after
// construction) would silently replace the post-quantum-capable defaults.
func TestOutboundClientsDoNotOverrideTLSDefaults(t *testing.T) {
	files := []string{
		filepath.Join("..", "pkg", "pyxis", "client.go"),
		filepath.Join("..", "pkg", "dockerhub", "client.go"),
		filepath.Join("..", "pkg", "ghcr", "client.go"),
	}

	for _, path := range files {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parsing %s: %v", path, err)
		}

		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.CompositeLit:
				sel, ok := n.Type.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := sel.X.(*ast.Ident)
				if !ok || pkg.Name != "httpx" || sel.Sel.Name != "Options" {
					return true
				}
				for _, elt := range n.Elts {
					kv, ok := elt.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					key, ok := kv.Key.(*ast.Ident)
					if ok && (key.Name == "Transport" || key.Name == "TLSConfig") {
						t.Errorf("%s: httpx.Options sets %s; outbound TLS must stay on Go defaults",
							path, key.Name)
					}
				}
			case *ast.AssignStmt:
				for _, lhs := range n.Lhs {
					sel, ok := lhs.(*ast.SelectorExpr)
					if !ok {
						continue
					}
					switch sel.Sel.Name {
					case "Transport", "TLSConfig", "TLSClientConfig":
						t.Errorf("%s: assigns %s; outbound TLS must stay on Go defaults",
							path, sel.Sel.Name)
					}
				}
			}
			return true
		})
	}

	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Fatal("http.DefaultTransport is not *http.Transport")
	}
	// net/http populates TLSClientConfig.NextProtos when it configures HTTP/2,
	// so a non-nil value is expected. What must never appear is a crypto pin.
	cfg := transport.TLSClientConfig
	if cfg == nil {
		return
	}
	if cfg.MinVersion != 0 || cfg.MaxVersion != 0 {
		t.Errorf("http.DefaultTransport pins TLS versions (%#x-%#x); httpx clones it",
			cfg.MinVersion, cfg.MaxVersion)
	}
	if cfg.CurvePreferences != nil {
		t.Errorf("http.DefaultTransport pins CurvePreferences %v; httpx clones it",
			cfg.CurvePreferences)
	}
	if cfg.CipherSuites != nil {
		t.Errorf("http.DefaultTransport pins CipherSuites; httpx clones it")
	}
	if cfg.InsecureSkipVerify {
		t.Errorf("http.DefaultTransport skips verification; httpx clones it")
	}
}

// TestManagerDoesNotPinTLSCryptoParameters catches crypto pinning that could be
// added outside buildTLSOpts, for example when wiring webhook.Options or
// metricsserver.Options directly.
func TestManagerDoesNotPinTLSCryptoParameters(t *testing.T) {
	forbidden := map[string]bool{
		"MinVersion":       true,
		"MaxVersion":       true,
		"CurvePreferences": true,
		"CipherSuites":     true,
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parsing main.go: %v", err)
	}

	ast.Inspect(file, func(node ast.Node) bool {
		sel, ok := node.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if forbidden[sel.Sel.Name] {
			t.Errorf("main.go:%d sets %s; TLS crypto parameters must stay on Go defaults",
				fset.Position(sel.Pos()).Line, sel.Sel.Name)
		}
		return true
	})
}
