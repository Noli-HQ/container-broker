# Noli Container Broker

Host-side broker (`noli-container-broker`) and in-container bridge (`noli-bridge`) powering Noli's isolated container runtime.

Both binaries are pure Go (`CGO_ENABLED=0`) with minimal dependencies and **zero `tailscale.com` runtime or `tsnet` dependencies**, keeping bulk container I/O, TLS termination, and egress policy enforcement completely off the Noli Node.js event loop.

## Architecture

```text
Host (macOS / Linux / Windows)                       Container (--network=none, --read-only)
+----------------------------------------------+     +--------------------------------------------+
| Noli Server (Node.js)                        |     | PID 1: noli-bridge init                    |
|  - Secret vault & egress policy              |     |   - Zombie reaper + graceful stop wait     |
|  - Owner-only ContainerIngress Unix socket   |     |   - PR_SET_DUMPABLE=0                      |
|      ^                                       |     |                                            |
|      | host-stamped IngressPreface + auth    |     | Bridge Carrier (UID 65532, non-dumpable)   |
|      v                                       |     |   - Control lane: 127.0.0.1:18081 (MCP)    |
| noli-container-broker serve                  |<===>|   - Bulk lane:    127.0.0.1:18080 (egress) |
|  - Dual-lane yamux mux over Docker hijack    |     |     (SO_REUSEADDR only; port-squat taint)  |
|  - Scoped-TLS provider gateway (ephem. CA)   |     |                                            |
|  - SNI-pinned + IP-pinned egress proxy       |     | Harness Exec (dynamic host UID:GID)        |
|  - Direct Docker Engine API client           |     |   - noli-bridge run -- <cmd...>            |
|      ^                                       |     |   - Own process group (-pgid)              |
|      | framed stdin/stdout/stderr/sig/exit   |<===>|   - Binary 5-byte frame protocol           |
| noli-container-broker exec-stdio             |     +--------------------------------------------+
+----------------------------------------------+
```

### Binaries & Packages

- **`cmd/noli-bridge`** (static Linux binary for `linux/amd64` and `linux/arm64`, mounted read-only inside containers at `/noli/bin/noli-bridge`):
  - `noli-bridge init [--grace 4.5s]` — Minimal PID 1 zombie reaper. On `SIGTERM`/`SIGINT`, broadcasts `SIGTERM` across the container PID namespace (`kill(-1, SIGTERM)`), polls `/proc` until all other processes exit (allowing `docker exec` harnesses to flush cleanly) up to `--grace`, then escalates to `SIGKILL`.
  - `noli-bridge agent --lane <control|bulk> --port <port>` — Disposable `yamux` server spawned over non-TTY hijacked `docker exec` under a dedicated bridge UID (e.g. `65532:<gid>`). Ignores `SIGTERM` during container stop so in-flight harness flushes finish before the broker tears down the lane.
  - `noli-bridge run -- <cmd...>` — Wraps a container harness inside its own process group (`Setpgid: true`) and speaks the 5-byte binary frame protocol (`stdin`, `stdout`, `stderr`, `signal`, `exit`, `eof`) with bounded stdin queueing, post-exit pipe draining, and a pre/post-exit write-wedge watchdog.
- **`cmd/noli-container-broker`** (host binary for `darwin`, `linux`, and `windows` on `arm64` and `amd64`):
  - `noli-container-broker serve --control <sock> [--ingress <sock>] [--docker <endpoint>]` — Long-lived host daemon communicating over an owner-only Unix domain socket (or protected-DACL Windows named pipe). Manages per-container ephemeral CAs, dual-lane `yamux` sessions, scoped-TLS vendor gateways, SNI/IP-pinned egress proxying, and framed `exec_stdio` bridging directly against the local Docker Engine endpoint.
  - `noli-container-broker exec-stdio --control <sock> --thread <id> [--user uid:gid] [--workdir /workspace] [--env K=V]... [--max-stdout-bytes N] -- <cmd...>` — Thin host child stub giving Noli adapters a native child PID, standard pipes, signal forwarding, and exit codes.
- **`internal/containerbridge`** — Wire protocol constants/framing, Docker multiplexed exec demuxer, ephemeral per-container ECDSA P-256 CA, TLS ClientHello SNI parser, post-DNS IP-pinned dialer, and Linux `PR_SET_DUMPABLE` helper.
- **`internal/containerbroker`** — Host broker control RPC server, Docker Engine HTTP/hijack client, dual-lane session manager with idle-zero active-only heartbeats, live-revocable `EgressPolicy`, and `EgressProxy`.

## Security Boundaries

1. **Zero secrets inside containers:** Real API keys and OAuth tokens remain strictly in the host Noli process. The broker holds per-container ephemeral CA private keys in host memory only, terminates scoped TLS for configured gateway hosts, authorizes each request over the owner-only `ContainerIngress` Unix socket, strips container-supplied auth headers, injects host credentials per request, and streams request/response bodies byte-for-byte (preserving prompt caching and SSE streaming) without following redirects.
2. **Gateway-only provider isolation:** Provider gateway hosts are never reachable through generic `CONNECT` tunnels—even if also present in the egress allowlist—preventing exfiltration with an attacker-supplied key.
3. **SNI-to-CONNECT & post-DNS IP pinning:** Generic `CONNECT` tunnels parse the TLS ClientHello SNI before dialing upstream and reject missing, malformed, or mismatched SNI (defeating shared-CDN smuggling). All outbound dials validate resolved destination IPs inside `net.Dialer.Control` right before `connect(2)`, blocking loopback, RFC1918, CGNAT/Tailscale (`100.64.0.0/10`), link-local/metadata (`169.254.0.0/16`, `fe80::/10`), IPv4-mapped IPv6, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), multicast, reserved ranges, and local host interface addresses (defeating DNS rebinding).
4. **Same-container isolation & port-squat detection:** `noli-bridge` clears `PR_SET_DUMPABLE` on Linux, runs its transport carrier under a distinct UID from harness processes, and binds `127.0.0.1` with `SO_REUSEADDR` only (never `SO_REUSEPORT`). An `EADDRINUSE` during attach is reported as `port_squat` so the broker fails closed and taints the container.
5. **Host-stamped MCP identity:** The host broker prepends an `IngressPreface` (`version`, `thread_id`, `generation`, `confinement: "container"`, `channel`) to every connection on the owner-only `ContainerIngress` socket, so container processes cannot forge thread identity or confinement level.
6. **Minimal dependency surface:**
   - macOS (`darwin/*`) `noli-container-broker`: Go stdlib + `github.com/hashicorp/yamux`.
   - Linux (`linux/*`) `noli-bridge` and `noli-container-broker`: Go stdlib + `github.com/hashicorp/yamux` + `golang.org/x/sys/unix` (`PR_SET_DUMPABLE`).
   - Windows (`windows/*`) `noli-container-broker`: Go stdlib + `github.com/hashicorp/yamux` + `github.com/tailscale/go-winio` + `golang.org/x/sys/windows` (owner-only named pipes).

## Development

Requires Go `1.27.4` (and Python 3.10+ for the stdlib-only release script).

```bash
# Vet and run tests with the race detector (Unix)
go vet ./...
go test -v -count=1 -race ./...

# Windows (pure Go, no cgo)
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test -v -count=1 ./...

# Audit external dependencies across all targets
python3 scripts/release/build.py deps-check

# Cross-compile all 8 release archives + manifest.json + SHA256SUMS.txt locally
python3 scripts/release/build.py build --dry-run --out dist
python3 scripts/release/build.py verify --dir dist

# Run release script unit tests
python3 -m unittest discover -v -s scripts/release -p '*_test.py'
```

## Release Artifacts

Tagged releases (`v*.*.*`) run full multi-OS CI verification, cross-compile all 8 pure-Go `CGO_ENABLED=0` binaries with `-mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -X main.version=<version>"`, smoke-test the built binaries on Ubuntu, macOS, and Windows, and publish deterministic assets to GitHub Releases:

- `noli-container-broker-darwin-arm64.tar.gz`
- `noli-container-broker-darwin-amd64.tar.gz`
- `noli-container-broker-linux-arm64.tar.gz`
- `noli-container-broker-linux-amd64.tar.gz`
- `noli-container-broker-windows-arm64.tar.gz`
- `noli-container-broker-windows-amd64.tar.gz`
- `noli-bridge-linux-arm64.tar.gz`
- `noli-bridge-linux-amd64.tar.gz`
- `manifest.json` — Deterministic release manifest (`schema_version`, `version`, `tag`, `source_commit`, `contracts`, and per-artifact archive/executable/license/notice SHA-256 digests and sizes) for lockfile pinning in `Noli-HQ/noli`.
- `SHA256SUMS.txt` — SHA-256 checksums for all 8 archives and `manifest.json`.

Each `.tar.gz` archive is packed deterministically (PAX format, sorted paths, zeroed timestamps/ownership) and contains the executable, `LICENSE`, `notices/GO-LICENSE`, `notices/MODULES.txt`, and license notices for every linked Go module.

## License

Licensed under the [GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`).
