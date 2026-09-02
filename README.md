# vpngw — A single-binary personal VPN gateway

A single-binary **personal VPN gateway**. One Rust daemon that owns three planes and
programs the Linux kernel to move the packets — no glued-together third-party containers,
no config generation.

- **Device plane** — a WireGuard server for your devices (peer management, QR/config export, stats).
- **Resolver plane** — a DNS server (per-device query log, DoH
  upstreams). Client port-53 traffic is force-redirected here by nftables, so a device that
  hard-codes `8.8.8.8` can't bypass filtering or per-domain steering.
- **Traffic plane** — one or more WireGuard clients to your VPN provider(s) (e.g. AirVPN) with
  **rule-based split routing**: matched destinations egress directly or through a chosen tunnel,
  everything else follows the default egress — with a fail-closed kill-switch.

It replaces a wg-easy + gluetun + AdGuard + sing-box stack with one program.

## How it works

The app is a **control plane**. It configures kernel WireGuard, `nftables` sets/chains, and
policy routing over netlink, then answers DNS. The kernel forwards at native speed.

```
 devices ──WireGuard──▶ wg0 (kernel)
                          │  nft marks each flow with its egress fwmark
         ┌────────────────┼──────────────────────────────────┐
         ▼ mark = direct  ▼ mark = <upstream>     ▼ unmarked → default egress
   physical uplink    wgvpn0 ──▶ provider A    wgvpn1 ──▶ provider B  (kernel)
   + masquerade
```

Each `routing.rules` entry names an egress (`direct` or an upstream) and matches by CIDR,
domain suffix, domain keyword/regex, or an imported sing-box rule-set. Per-domain routing is
DNS-driven: when the resolver answers a name that matches a rule, it inserts the resolved IPs
into that egress's nftables set (with a TTL), so subsequent packets to those IPs are marked and
steered. Default egress is the VPN; if the tunnel drops, non-direct traffic is dropped rather
than leaked.

**Rule-sets** (`routing.rules[].rule_sets`) pull in curated sing-box binary `.srs` files: the
container is decoded and its `domain`/`domain_suffix`/`ip_cidr` entries are merged into the
owning rule at startup (cached under `state_dir/rulesets/`, offline-safe), then re-fetched and
hot-reloaded on an interval.

## Quick start

1. Copy and edit the config:
   ```
   cp config.example.yaml config.yaml
   # fill in upstreams[].{private_key,peer_public_key,endpoint}, set server.wg.public_endpoint,
   # review routing.rules and dns
   ```
2. Ensure the host can load kernel WireGuard: `sudo modprobe wireguard`.
3. Run:
   ```
   docker compose up -d --build
   ```

Manage devices at the web UI on `ui.listen` (default `:51821`): add a device, scan the QR with
the WireGuard app, done. Live throughput, active connections, per-device DNS log, and gateway
status are on the same page.

The API and UI require an access token. One is generated on first boot and logged once:

```
docker compose logs vpngw | grep "API bearer token"
```

Paste it into the UI when prompted; it is kept in that browser. Pin your own with `ui.token`
instead. Compose publishes the UI on the host's loopback only, so reach it over an SSH tunnel
(`ssh -L 51821:localhost:51821 gateway`) or through the VPN itself.

## Upgrading safely

Your whole network routes through this gateway, so upgrades use a health-gated,
auto-rollback flow instead of a bare rebuild:

```
scripts/update.sh
```

It builds a uniquely-tagged candidate image, pre-flight `--check`s it against your live
config, promotes it, then polls `/api/health` (and a real DNS resolution probe). If the
new version isn't healthy within `HEALTH_TIMEOUT` (default 60s) it **automatically reverts
to the image you were running** and re-verifies it — no manual recovery.

Two things make this comfortable:

- The daemon is a _control plane_, but in bridge mode WireGuard, routing and the nftables
  table live in the **container's** network namespace — so swapping the container tears the
  data plane down and the new one reprograms it on start. Expect a brief forwarding blip
  during the swap (devices re-handshake once `wg0` is back); the health gate + auto-rollback
  keep that window short and revert a bad image before it lingers. (Persistent peer keys and
  identity live in the `vpngw-state` volume, so device configs stay valid across upgrades.)
- `docker-compose.yml` runs a specific tag via `VPNGW_TAG` (in `.env`, managed by the
  script), not an overwritten `latest`, so the previous known-good image is always intact
  to roll back to. Copy `.env.example` to `.env` before the first `update.sh` run.

## Configuration

One file, `config.yaml` (see `config.example.yaml` for a fully-commented template):

- `server.wg` — the WireGuard server for your devices: `address`/`address6` (the gateway
  takes the `.1`), `listen_port`, `private_key`, and `public_endpoint` (the host your
  devices dial, baked into generated peer configs).
- `upstreams` — a **list** of provider tunnels, each with a `name`, WireGuard keys, and a
  concrete `endpoint` ip:port. Table ids and fwmarks are auto-allocated and persisted, not
  configured here.
- `routing.default` — where unmatched traffic egresses (an upstream `name`, or `direct`,
  fail-closed).
- `routing.rules` — carve-outs. Each rule has `to:` (`direct` or an upstream name) plus any
  of `cidrs`, `domains` (suffix), `domain_keywords` (substring), `domain_regexes`, and
  `rule_sets` (sing-box `.srs`). A destination matching both a `direct` rule and an upstream
  rule egresses direct.
- `dns` — DoH/Do53 `upstreams` and the resolver `port`.
- `performance` — optional kernel tuning (`mss_clamp`, per-interface `mtu`).
- `ui.listen` — where the management UI/API listens (default `0.0.0.0:51821`; compose publishes
  it on the host's `127.0.0.1` only).
- `ui.token` — bearer token required on `/api/*`. `auto` (default) generates and persists one,
  logged once at startup; `{ literal: … }` / `{ file: … }` pin a known value. `{ literal: "" }`
  disables authentication, which is only reasonable when the listen address is unreachable from
  anywhere untrusted.
- `state_dir` — mutable state directory (default `/var/lib/vpngw`).

Device state (peers, generated keys, allocated fwmarks/table ids) is **not** in this file —
it lives in a SQLite store under `state_dir` and is managed through the UI/API.

## CLI

```
vpngw --config PATH        # run the gateway (needs NET_ADMIN + wireguard module)
vpngw --check              # validate config and exit (offline, no rule-set fetch)
vpngw --health-check       # probe the running daemon's /api/health; exit 0 if healthy
vpngw --version            # print version + the git sha it was built from
vpngw --dump-nft           # print the nftables ruleset that would be applied
vpngw --explain-route IP   # report which egress a destination takes, and why, stage by stage
                           # (add --port N to see DNS interception, --pinned-mark M for an
                           #  already-established flow)
vpngw --no-kernel          # run DNS + API only, skip kernel programming (local dev)
vpngw --dns-only           # run just the resolver (local dev)
vpngw --teardown-on-exit   # remove the nftables table on any exit (default: keep it across
                           # SIGTERM restarts/upgrades so forwarding doesn't drop)
vpngw --evidence-dir DIR   # record a verification evidence bundle for this run (see below)
```

The config path defaults to `/etc/vpngw/config.yaml` (`--config`/`-c`, env `VPNGW_CONFIG`).
Logs go to stderr; `--dump-nft` writes the ruleset to stdout. Set `VPNGW_LOG=debug` for
verbose logging.

## API

Served by the axum API on `ui.listen`:

All routes except `/api/health` require `Authorization: Bearer <ui.token>`. Health is exempt so
the container HEALTHCHECK can reach it; it exposes only liveness booleans and the build id.

- `GET /api/health` — 200 when the controller has converged and every plane is up, else 503,
  with per-plane detail, convergence phase and build id. **Unauthenticated.**
- `GET /api/controller` — the full controller status: desired vs observed generation,
  convergence phase, outstanding drift, failed actions, per-upstream evidence.
- `GET /api/version` — version + git sha.
- `GET /api/status` — gateway summary (interfaces, upstreams, default egress, uplink, DNS,
  rule/peer counts).
- `GET /api/rules` — the resolved routing rules, default egress, and uplink.
- `GET /api/peers` (metadata only — never key material), `POST /api/peers {name}` (the one
  response that returns the new device's key), `DELETE /api/peers/{pubkey}`,
  `POST /api/peers/{pubkey}/enabled {enabled}`. A mutation answers 2xx only once the change has
  reached the kernel; 503 means "recorded, still converging".
- `GET /api/peers/{pubkey}/config` (WireGuard `.conf`), `GET /api/peers/{pubkey}/qr` (SVG).
- `GET /api/peers/{pubkey}/dns` — recent DNS lookups made by that device.
- `GET /api/wg/stats` — live per-peer WireGuard handshake/transfer stats.
- `GET /api/connections` — live active connections (from conntrack), attributed per device
  with destination hostname and the egress each was routed through.
- `GET /api/traffic` — current up/down throughput, aggregate and per device.

Peer public keys contain `/`, `+`, `=` — clients must `encodeURIComponent(pubkey)` for the
`/api/peers/{pubkey}/…` routes.

## Web UI

The management UI is a React + TypeScript app in [`web/`](web/), built with Vite. Its
production bundle is embedded into the `vpngw` binary at compile time (`build.rs` runs
`npm run build`; the `dist/` output is baked in via `rust-embed`) and served by the axum
API as a fallback route — so shipping stays one binary, one container.

Develop against a running daemon:

```sh
cargo run -- --config config.dev.yaml --no-kernel   # daemon + API (config.dev.yaml → :51821)
cd web && npm install && npm run dev                 # Vite on :5173, proxies /api → :51821
```

`npm run build` produces `web/dist`. A plain `cargo build` runs that for you when Node is
present; set `VPNGW_SKIP_WEB_BUILD=1` to skip it (embeds a placeholder). Point the dev
proxy elsewhere with `VITE_API=http://host:port`.

## Verification

The gateway can record what it wanted, what it saw, what it decided and what it changed, as a
versioned evidence bundle. A bundle is verified **offline**, with nothing running:

```
vpngw --evidence-dir ./evidence/run-1     # record a run
vpngw-test verify ./evidence/run-1        # reach a verdict, later, anywhere
```

Exit codes are `0` pass, `1` fail, `2` the bundle is not usable evidence, `3` undecided.
`--strict` treats undecided as failure (for CI); `--require-real` rejects a pass drawn from a
simulated kernel.

A bundle is self-contained — the configuration, the desired policy, every observation of the
kernel, the decisions and actions, and any traffic that was injected — so a CI failure can be
diagnosed from the artifact without reproducing it:

```
evidence/<run-id>/
  meta.json          identity, provenance, hashes, and whether the bundle is complete
  config.yaml        the configuration (secrets already render as <redacted>)
  policy-plan.json   the desired state
  events.jsonl       the trace, one typed JSON object per line
  snapshots/         observed kernel state, referenced by id from the trace
  artifacts/         independent readbacks (ip rule, ip route)
  verdict.json       the verifier's report
```

What the verifier checks is deliberately narrow and independently expressed: that nothing ever
reached the physical uplink without authorization, that a generation is only published as
converged when it really is, that every kernel change had someone entitled to make it, and that
an action reporting success actually achieved something. It never re-derives which actions the
controller *should* have chosen — that would just be a second implementation to keep in step.

One asymmetry is worth knowing about: a flow that never arrives anywhere leaves the run
**undecided** rather than passing. Silence is equally consistent with the kill-switch working
and with a broken listener, so proving a drop takes positive evidence.

## Build notes

- The Docker build stage installs `nodejs`/`npm` so `build.rs` can build the web UI.
- `cargo bench` needs `-j 4` (`ring`'s C build OOMs under GCC 12 `-O3` at high parallelism).
- Kernel dataplane requires `NET_ADMIN` and a host `wireguard` module. Compilation, the
  test suite, `--check`, `--dump-nft`, `--no-kernel`, and `--dns-only` run anywhere.
- `./scripts/test-kernel.sh` runs the tests that need a real kernel — routing and packet
  conformance, and the data-plane evidence tier — in a privileged container.
