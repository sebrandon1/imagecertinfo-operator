# Security and Post-Quantum Cryptography

This page records how the operator uses TLS and cryptography, and the checks that keep the
post-quantum (PQC) posture from regressing. The short version: the operator relies on Go's
`crypto/tls` defaults, which in Go 1.24+ enable hybrid ML-KEM key exchange. Nothing here pins
curves, cipher suites or TLS versions.

## Posture at a glance

- **Outbound TLS** (Pyxis, Docker Hub, GHCR, Quay): Go defaults. Hybrid post-quantum key
  exchange is enabled and negotiates whenever the peer supports it.
- **Inbound TLS** (metrics and webhook servers): Go defaults, plus one modifier that disables
  HTTP/2. No crypto parameters are set.
- **Application cryptography**: no asymmetric cryptography, key generation or signing. The only
  primitive used directly is SHA-256, for parsing image digests.
- **Quantum impact**: key exchange is the harvest-now-decrypt-later risk, and it is covered by
  ML-KEM hybrids. Symmetric primitives (AES-GCM, SHA-256) are not meaningfully weakened by
  quantum computers.

## TLS: outbound clients

| Registry | Code path | TLS configuration |
|---|---|---|
| Red Hat Pyxis | `pkg/pyxis/client.go` → `go-toolbox/httpx` | Go defaults |
| Docker Hub | `pkg/dockerhub/client.go` → `go-toolbox/httpx` | Go defaults |
| GHCR / GitHub API | `pkg/ghcr/client.go` → `go-toolbox/httpx` | Go defaults |
| Quay.io | `go-quay` (upstream module) | Go defaults, upstream-owned |

`httpx` clones `http.DefaultTransport` and applies only dial and TLS-handshake timeouts. The
clients pass it a base URL, a timeout and headers — never a `Transport` or a `TLSConfig`. Passing
either would replace Go's defaults and could silently remove post-quantum key exchange.

The Quay client lives in `github.com/sebrandon1/go-quay`, so this repository cannot guard its
configuration.

## TLS: manager servers

The webhook and metrics servers receive the options returned by `buildTLSOpts` in `cmd/main.go`.
When `--enable-http2` is false (the default), the only option sets
`NextProtos = []string{"http/1.1"}` to avoid the HTTP/2 Stream Cancellation and Rapid Reset CVEs.
That leaves `MinVersion`, `MaxVersion`, `CurvePreferences` and `CipherSuites` at their zero values,
so Go's defaults apply. See [HTTP/2](configuration.md#http2) for the flag itself.

Certificates come from the paths passed with `--metrics-cert-path` and `--webhook-cert-path`, or
from controller-runtime's self-signed generator when none is supplied.

## Default key exchange in Go 1.27

Go's fixed preference order is:

1. `X25519MLKEM768` (hybrid, ML-KEM-768)
2. `SecP256r1MLKEM768` (hybrid, ML-KEM-768)
3. `SecP384r1MLKEM1024` (hybrid, ML-KEM-1024)
4. `MLKEM1024` (pure ML-KEM-1024) — **disabled by default**
5. `X25519`, P-256, P-384, P-521 (classical)

All three hybrid groups are enabled by default. `CurvePreferences` can only *enable* groups; it
cannot reorder them. Pure `MLKEM1024` is the one ML-KEM group Go disables, and this project
intentionally does not enable it: no upstream used here accepts it, and enabling it would mean
pinning `CurvePreferences`, which would also freeze out future default groups.

Two GODEBUG settings can turn the defaults off. `tlsmlkem=0` disables all ML-KEM groups;
`tlssecpmlkem=0` disables only the P-256 and P-384 hybrids. Their defaults come from the `go`
directive in `go.mod`, so downgrading that directive is enough to lose PQC. The regression guard
below fails in both cases.

## Signatures

Go 1.27 advertises ML-DSA (`MLDSA44`, `MLDSA65`, `MLDSA87`) in its default signature-scheme list.
Public CAs do not issue ML-DSA certificates yet, so certificate authentication is still RSA or
ECDSA. Post-quantum key exchange protects recorded traffic against a future quantum computer; it
does not make certificate authentication post-quantum today. This is an ecosystem limitation, not
a configuration gap in this operator.

## Application cryptography

The operator does not generate keys, sign tokens or verify signatures. It parses image digests with
`crypto/sha256`. There is therefore no application-level asymmetric cryptography to migrate.

## CNSA 2.0

CNSA 2.0 asks for ML-KEM-1024. The hybrid ML-KEM-1024 group, `SecP384r1MLKEM1024`, is already
offered by default. Whether it is used depends on the peer: the upstreams below negotiate the
smaller ML-KEM-768 hybrid, or nothing post-quantum. Enabling pure `MLKEM1024` would not change
that, and would override Go's defaults.

## Live upstream probe (2026-12-03)

A manual TLS 1.3 probe of the endpoints the operator actually calls, with OpenSSL 4.1.1:

| Endpoint | Registry | Negotiated group |
|---|---|---|
| `catalog.redhat.com` | Pyxis | `X25519MLKEM768` |
| `hub.docker.com` | Docker Hub | `X25519MLKEM768` |
| `api.github.com` | GHCR | `X25519` (classical only) |
| `quay.io` | Quay | `X25519` (classical only) |

The last two are upstream limitations. The operator offers the hybrid groups; those servers do not
accept them. Re-check periodically, since this is a point-in-time observation rather than a
CI-tested assertion.

Run the probe again with:

```bash
for host in catalog.redhat.com hub.docker.com api.github.com quay.io; do
  printf '%-20s ' "$host"
  openssl s_client -connect "${host}:443" -servername "$host" -tls1_3 </dev/null 2>/dev/null \
    | grep -E "Negotiated TLS1.3 group|Peer Temp Key" | head -1
done
```

OpenSSL 3.5 or newer is needed to print ML-KEM group names; older versions report an unknown
group. Restricting the client to one group with `-groups X25519MLKEM768` shows whether a server
accepts it.

## Regression guard

`make test` runs `cmd/pqc_test.go`, which fails if the posture changes:

| Test | What it catches |
|---|---|
| `TestBuildTLSOptsPreservesCryptoDefaults` | A manager TLS modifier that sets `MinVersion`, `MaxVersion`, `CurvePreferences` or `CipherSuites`. |
| `TestPQCHandshakeNegotiatesX25519MLKEM768` | A real TLS 1.3 handshake that stops negotiating ML-KEM — from a `go.mod` directive downgrade, a `godebug` directive, or `GODEBUG=tlsmlkem=0`. |
| `TestOutboundClientsDoNotOverrideTLSDefaults` | A registry client passing `Transport` or `TLSConfig` to `httpx.Options`, assigning a TLS transport after construction, or a globally pinned `http.DefaultTransport`. |
| `TestManagerDoesNotPinTLSCryptoParameters` | Crypto pinning added anywhere in `cmd/main.go`, including outside `buildTLSOpts`. |

If the handshake test fails, fix the configuration. Do not "fix" it by setting
`CurvePreferences`.

## Known limitations (out of scope)

- `config/prometheus/monitor.yaml` scrapes the metrics endpoint with `insecureSkipVerify: true`
  because the default metrics certificate is self-signed. The cert-manager patch that would make
  verification possible has not been enabled. This affects trust in the scrape, not key exchange.
- Post-quantum certificates are not used because no public CA issues ML-DSA certificates yet.
- The Quay client's TLS settings are owned by the `go-quay` module.
