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
  - On the bulk lane the agent also serves `dial_local` and, for container-to-container (C2C) connections, `c2c_listen` / `c2c_close`: an ephemeral `127.0.0.1:0` listener whose connections return to the broker as framed streams.
  - `noli-bridge run [--tty] [--flow-control] -- <cmd...>` — Wraps a container harness inside its own process group (`Setpgid: true`) and speaks the 5-byte binary frame protocol (`stdin`, `stdout`, `stderr`, `signal`, `exit`, `eof`) with bounded stdin queueing, post-exit pipe draining, and a pre/post-exit write-wedge watchdog.
- **`cmd/noli-container-broker`** (host binary for `darwin`, `linux`, and `windows` on `arm64` and `amd64`):
  - `noli-container-broker serve --control <sock> [--ingress <sock>] [--restricted-socket <sock>] [--docker <endpoint>]` — Long-lived host daemon communicating over an owner-only Unix domain socket (or protected-DACL Windows named pipe). Manages per-container ephemeral CAs, dual-lane `yamux` sessions, scoped-TLS vendor gateways, SNI/IP-pinned egress proxying, and framed `exec_stdio` bridging directly against the local Docker Engine endpoint.
  - `noli-container-broker exec-stdio --control <sock> --thread <id> [--user uid:gid] [--workdir /workspace] [--env K=V]... [--max-stdout-bytes N] -- <cmd...>` — Thin host child stub giving Noli adapters a native child PID, standard pipes, signal forwarding, and exit codes.
- **`internal/containerbridge`** — Wire protocol constants/framing, Docker multiplexed exec demuxer, ephemeral per-container ECDSA P-256 CA, TLS ClientHello SNI parser, post-DNS IP-pinned dialer, and Linux `PR_SET_DUMPABLE` helper.
- **`internal/containerbroker`** — Host broker control RPC server, Docker Engine HTTP/hijack client, dual-lane session manager with idle-zero active-only heartbeats, live-revocable `EgressPolicy`, and `EgressProxy`.

## Security Boundaries

1. **Zero secrets inside containers:** Real API keys and OAuth tokens remain strictly in the host Noli process. The broker holds per-container ephemeral CA private keys in host memory only, terminates scoped TLS for configured gateway hosts, authorizes each request over the owner-only `ContainerIngress` Unix socket, strips container-supplied auth headers, injects host credentials per request, and streams request/response bodies byte-for-byte (preserving prompt caching and SSE streaming) without following redirects.
2. **Gateway-only provider isolation:** Provider gateway hosts are never reachable through generic `CONNECT` tunnels—even if also present in the egress allowlist—preventing exfiltration with an attacker-supplied key.
3. **SNI-to-CONNECT & post-DNS IP pinning:** Generic `CONNECT` tunnels parse the TLS ClientHello SNI before dialing upstream and reject missing, malformed, or mismatched SNI (defeating shared-CDN smuggling). All outbound dials validate resolved destination IPs inside `net.Dialer.Control` right before `connect(2)`, blocking loopback, RFC1918, CGNAT/Tailscale (`100.64.0.0/10`), link-local/metadata (`169.254.0.0/16`, `fe80::/10`), IPv4-mapped IPv6, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), multicast, reserved ranges, and local host interface addresses (defeating DNS rebinding).
4. **Same-container isolation & port-squat detection:** `noli-bridge` clears `PR_SET_DUMPABLE` on Linux, runs its transport carrier under a distinct UID from harness processes, and binds `127.0.0.1` with `SO_REUSEADDR` only (never `SO_REUSEPORT`). An `EADDRINUSE` during attach is reported as `port_squat` so the broker fails closed and taints the container.
5. **Host-stamped MCP identity:** The host broker prepends an `IngressPreface` (`version`, `thread_id`, `generation`, `confinement: "container"`, `channel`) to every connection on the owner-only `ContainerIngress` socket, so container processes cannot forge thread identity or confinement level.
6. **Model servers are the only loopback exception:** `127.0.0.1:18082/model-server/<serverId>/v1/...` is authorized by Node on every request. A local server is reached through `NewModelServerDialer`, which accepts one literal loopback IP and port, resolves no names and follows no redirects. The general egress dialers still block loopback and private addresses. `model_revoke` ends requests already in progress, including one still waiting for authorization.
7. **Mesh sees three operations:** `--restricted-socket` serves only `capabilities`, `dial_local`, `exec_stdio` and `sftp_stdio` on its own owner-only endpoint, which must sit in a `0700` directory and accepts only this user's processes. If it cannot start, the broker keeps running and reports `restricted_mesh: false`. It never shares a dispatcher with the Node control socket. Execs run as the attached container's harness user in `/workspace` with a broker-pinned environment; Node may add per-thread `GIT_CONFIG_*` settings through `restricted_env` on `attach` and `update_policy`, and Mesh can neither send nor override them.
8. **Generation-bound C2C:** a `c2c_bind` grant names exact source and target generations. Unbinding, detaching either container or shutting down closes the listener and resets its live connections. C2C and Mesh callers can never reach ports `4096` or `18080`–`18082`; Node's own control socket can still dial `4096`.
9. **Minimal dependency surface:**
   - macOS (`darwin/*`) `noli-container-broker`: Go stdlib + `github.com/hashicorp/yamux`.
   - Linux (`linux/*`) `noli-bridge` and `noli-container-broker`: Go stdlib + `github.com/hashicorp/yamux` + `golang.org/x/sys/unix` (`PR_SET_DUMPABLE`).
   - Windows (`windows/*`) `noli-container-broker`: Go stdlib + `github.com/hashicorp/yamux` + `github.com/tailscale/go-winio` + `golang.org/x/sys/windows` (owner-only named pipes).

## C2C and Mesh Wire Notes

- Framed streams use the 5-byte exec header: `Data` (1, 1–32768 bytes) and `EOF` (6, empty). A transport that closes before both `EOF` records is an abort, and the application's TCP connection is reset.
- `c2c_bind` with `mode: "local"` takes `target_thread_id`, `target_generation` and `target_port`; `mode: "mesh"` takes `mesh_c2c_endpoint` (Mesh's `<control>.c2c`) and needs a 64-character lowercase hex `grant_id`. It replies with `listen_port`. Repeating an identical bind returns the same port.
- C2C listeners live in the source bridge's bulk lane. If that lane drops, its grants are withdrawn and Node must bind again, which may return a different port. `c2c_watch` streams a container's bindings and `bulk_epoch`, which rises whenever its lane is replaced; `c2c_list` and `status` report the same once.
- `c2c_unbind` ends the grant's authority at once. `drain_timeout` means a stalled lane has not yet confirmed that its connections closed.
- Control `dial_local` checks `generation` when it is given.
- `attach` reports `c2c` and `restricted_mesh` from what the attached bridge supports, so a container created by an older release refuses these features instead of misbehaving.

## Engines

`--docker` accepts any local Docker-compatible endpoint, including rootless Podman (`unix:///run/user/<uid>/podman/podman.sock`) and Podman Machine sockets.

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

# Dry-run the 5-artifact Canary subset locally
python3 scripts/release/build.py build --dry-run --channel canary --out dist-canary
python3 scripts/release/build.py verify --dir dist-canary --expected-channel canary

# Run release script unit tests
python3 -m unittest discover -v -s scripts/release -p '*_test.py'
```

## Release Tracks & Artifacts

All release tracks run full multi-OS CI verification (`go vet`, `go test -race` on Unix, pure-Go tests on Windows, strict dependency audit via `build.py deps-check`, and cross-compile verification), build deterministic pure-Go `CGO_ENABLED=0` binaries with `-mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -X main.version=<version>"`, and smoke-test the built binaries on Ubuntu (`linux-amd64` broker + bridge), macOS (`darwin-arm64`), and Windows (`windows-amd64`):

| Track | Workflow | Trigger | Version & Tag Format | Artifacts Published | GitHub Release & Retention |
| --- | --- | --- | --- | --- | --- |
| **Stable** | `.github/workflows/release.yml` | Push `v*.*.*` tag on `main` | `X.Y.Z` / `vX.Y.Z` | Full **8** archives (`noli-container-broker` × 6 + `noli-bridge` × 2) + `manifest.json` + `SHA256SUMS.txt` | Standard release (updates `/releases/latest` unless `-pre`); retained permanently |
| **Nightly** | `.github/workflows/prerelease.yml` | Manual force-push to pointer branch `nightly` or `workflow_dispatch` on `--ref nightly` | `0.0.0-nightly.YYYYMMDD.<run_number>` / `nightly-<version>` | Full **8** archives + `manifest.json` + `SHA256SUMS.txt` | GitHub **prerelease** (`--latest=false`, never touches `/releases/latest`); keeps newest **10** `nightly-*` prereleases |
| **Canary** | `.github/workflows/prerelease.yml` | Manual force-push to pointer branch `canary` or `workflow_dispatch` on `--ref canary` | `0.0.0-canary.YYYYMMDD.<run_number>` / `canary-<version>` | Fast **5** archives (`noli-container-broker` for `darwin-arm64`, `linux-amd64`, `windows-amd64` + `noli-bridge` for `linux-arm64`, `linux-amd64`) + `manifest.json` + `SHA256SUMS.txt` | GitHub **prerelease** (`--latest=false`, never touches `/releases/latest`); keeps newest **10** `canary-*` prereleases |

There are **no** automatic prerelease builds on `staging` pushes (ordinary CI still runs via `.github/workflows/ci.yml`) and **no** nightly cron schedules. Prerelease runs use per-track concurrency (`cancel-in-progress: true` scoped to `refs/heads/canary` or `refs/heads/nightly`) so rapid pointer pushes supersede in-flight runs on the same track without interfering with the other track.

### Triggering Canary & Nightly Prereleases

```bash
# Publish a Canary prerelease from origin/staging (or any test commit)
git push --force origin origin/staging:refs/heads/canary

# Publish a Nightly prerelease from origin/staging
git push --force origin origin/staging:refs/heads/nightly

# Manually trigger (or rebuild the same commit, since re-pushing the same SHA is a GitHub no-op)
gh workflow run prerelease.yml --ref canary
gh workflow run prerelease.yml --ref nightly

# Preview pruning locally without modifying GitHub
python3 scripts/release/build.py prune --channel canary --keep 10 --dry-run
```

### Prerelease Operational Notes

- **SemVer ordering:** Prereleases default to base version `0.0.0` (constrained to `0.0.x`), which sorts strictly below all stable releases starting at `v0.0.1` (`0.0.x` sorts strictly below `v0.1.0+`). Compare prerelease versions only within a single track (`canary` vs `canary`, `nightly` vs `nightly`).
- **Verification scope:** Both `canary` and `nightly` run the full `ci.yml` verification job (multi-OS tests, 8-target dependency audit, and cross-compile check) before packaging; `canary` packages and publishes only the 5-artifact subset (`darwin-arm64`, `linux-amd64`, `windows-amd64` brokers + both Linux bridges).
- **Workflow prerequisites:** `workflow_dispatch` requires `.github/workflows/prerelease.yml` to exist on the default branch (`main`), and the commit pushed to `canary` or `nightly` must contain `prerelease.yml` and the compatible `scripts/release/build.py`. Commits containing `[skip ci]` in the head commit message suppress push triggers (use `workflow_dispatch` instead). If a pointer commit edits `.github/workflows/*` relative to `main`, land the workflow change on `main` first so `GITHUB_TOKEN` tag creation is not restricted.
- **Trust boundary & rulesets:** Only the `publish` job receives `contents: write` (`verify`, `build`, and `smoke` stay `contents: read`), and pointer-branch pushes execute that commit's workflow. Restrict pushes to `canary` and `nightly` to trusted maintainers via GitHub branch rulesets, and scope any tag-protection ruleset to `v*` (not `*`) so track retention pruning can delete expired `canary-*` and `nightly-*` tags.

### Artifact Inventory

Full 8-artifact matrix (Stable & Nightly; Canary omits `darwin-amd64`, `linux-arm64`, and `windows-arm64` host brokers):

- `noli-container-broker-darwin-arm64.tar.gz` *(Stable, Nightly, Canary)*
- `noli-container-broker-darwin-amd64.tar.gz` *(Stable, Nightly)*
- `noli-container-broker-linux-arm64.tar.gz` *(Stable, Nightly)*
- `noli-container-broker-linux-amd64.tar.gz` *(Stable, Nightly, Canary)*
- `noli-container-broker-windows-arm64.tar.gz` *(Stable, Nightly)*
- `noli-container-broker-windows-amd64.tar.gz` *(Stable, Nightly, Canary)*
- `noli-bridge-linux-arm64.tar.gz` *(Stable, Nightly, Canary)*
- `noli-bridge-linux-amd64.tar.gz` *(Stable, Nightly, Canary)*
- `manifest.json` — Deterministic release manifest (`schema_version`, `channel`, `prerelease`, `version`, `tag`, `source_commit`, `contracts`, and per-artifact archive/executable/license/notice SHA-256 digests and sizes) for lockfile pinning in `Noli-HQ/noli`.
- `SHA256SUMS.txt` — SHA-256 checksums for all published archives in the release and `manifest.json`.

Each `.tar.gz` archive is packed deterministically (PAX format, sorted paths, zeroed timestamps/ownership) and contains the executable, `LICENSE`, `notices/GO-LICENSE`, `notices/MODULES.txt`, and license notices for every linked Go module.

## License

Licensed under the [GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`).
