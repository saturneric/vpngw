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

By default the API and UI are **open**: they are meant to be reached from your own devices over
the VPN (the gateway's `wg0` address, e.g. `http://10.8.0.1:51821`). Anyone who can reach the
port can mint peers and read their configs, so keep it off untrusted networks — check the
`ports:` binding in `docker-compose.yml` and the host firewall.

Passkey login is opt-in. Browsers allow passkeys only over HTTPS on a domain name, so put a TLS
reverse proxy (Caddy, Traefik, …) in front of `ui.listen` and set:

```yaml
ui:
  passkey:
    rp_id: vpngw.example.com              # the host the browser shows (or a parent domain)
    origin: https://vpngw.example.com     # the exact URL the proxy serves the UI at
```

After a restart, register a passkey under **Config → Passkey login**. Until the first one exists
the API stays open; from then on every route except `/api/health` and the login flow needs a
session (an `HttpOnly` cookie, 30 days). Lost every passkey? `docker exec vpngw vpngw
--reset-passkeys` clears them and reopens the API.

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
- `ui.listen` — where the management UI/API listens (default `0.0.0.0:51821`). `ui.token`
  from older configs is accepted, ignored, and warned about.
- `ui.passkey` — opt-in passkey login: `{ rp_id, origin }`, see above. Needs a restart.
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

Open unless passkey login is configured and a passkey registered; then every route below except
`/api/health` and `/api/auth/{status,login/*,logout,register/*}` needs the session cookie.
`/api/auth/register/*` is open only for the first passkey. `GET /api/auth/passkeys` lists them,
`DELETE /api/auth/passkeys/{id}` removes one.

- `GET /api/health` — 200 when the controller has converged and every plane is up, else 503,
  with per-plane detail, convergence phase and build id.
- `GET /api/controller` — the full controller status: desired vs observed generation,
  convergence phase, outstanding drift, failed actions, per-upstream evidence.
- `GET /api/version` — version + git sha.
- `GET /api/status` — gateway summary (interfaces, upstreams, default egress, uplink, DNS,
  rule/peer counts).
- `GET /api/rules` — the resolved routing rules, default egress, and uplink.
- `GET /api/peers` (metadata only — never key material), `POST /api/peers {name}` (the one
  response that returns the new device's key), `DELETE /api/peers/{pubkey}`,
  `POST /api/peers/{pubkey}/enabled {enabled}`. A mutation answers 2xx only once the change has
  reached the kernel; 503 means "recorded, still converging". `PATCH /api/peers/{pubkey} {name}`
  renames a device; names are not kernel state, so it never waits.
- `GET /api/peers/{pubkey}/config` (WireGuard `.conf`), `GET /api/peers/{pubkey}/qr` (SVG).
- `GET /api/peers/{pubkey}/dns` — recent DNS lookups made by that device.
- `GET /api/wg/stats` — live per-peer WireGuard handshake/transfer stats.
- `GET /api/connections` — live active connections (from conntrack), attributed per device
  with destination hostname and the egress each was routed through.
- `GET /api/traffic` — current up/down throughput, aggregate and per device.
- `GET /api/traffic/history?window=10m|1h|24h` — recent throughput (per second for 10m, per
  minute otherwise), aggregate and per device. In memory; a restart starts it again.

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

Four tabs: **Dashboard**, **Rules**, **System** and **Config**.

The dashboard leads with whether the policy is actually in force, because nothing else on it can
tell you. Throughput keeps climbing through a gateway whose firewall is stale, whose upstream
tunnel authenticates nobody, or that has drift no pass is repairing — the traffic counters look
identical either way. So the first figure is the controller's own verdict and its two
generations, the default egress carries the tunnel's real handshake state beside its name, and
anything the daemon can prove is wrong is stated in full above them: which actors have drifted,
which upstreams have stopped returning traffic, how many passes have ended without converging,
and whether the recorder has degraded — that last one saying explicitly that the gateway itself
is unaffected. When there is nothing to report it renders nothing, so a notice appearing means
something. The detail behind each one is on the System tab, one click away.

The figures come from the generation actually in force rather than the one the process started
with: `/api/status` reads the same `EffectiveRules` snapshot the Rules tab does, so applying a
config change moves the dashboard with it instead of leaving it describing the old routing until
a restart.

## Verification

The gateway can record what it wanted, what it saw, what it decided and what it changed, as a
versioned evidence bundle. A bundle is verified **offline**, with nothing running:

```
vpngw --evidence-dir ./evidence/run-1     # record a run
vpngw-test verify ./evidence/run-1        # reach a verdict, later, anywhere
```

Exit codes are `0` pass, `1` fail, `2` the bundle is not usable evidence, `3` undecided.
`--strict` treats undecided as failure (for CI); `--require-real` rejects a pass drawn from a
simulated kernel, `--require-data-plane` one that never saw a packet, and `--require-converged`
one that did not reach its desired state.

That last flag exists because **a pass is not a success report**. `Pass` means the evidence
proves every applicable invariant held — including for a run whose firewall installation failed,
which then skipped everything else and never brought the client interface up. That run failed
safely, and saying so is the whole point. So every report prints the operational result beside
the verdict, and they are allowed to disagree:

```
Verification:       PASS
Controller phase:   DEGRADED
Generation:         desired 1, observed 0
Converged at end:   no
Coverage:           control plane only (no packet observed)
Evidence source:    real kernel 6.18.40 (netns vpngw-e2e-gw)
```

### Changing the configuration without a restart

The Config tab shows `config.yaml` as the daemon parsed it and lets you edit and apply it. Two
things about that are worth knowing before you use it.

**Secrets are shown as `<redacted>`, and that placeholder is load-bearing.** Leave it alone and
the existing key is kept; replace it and the replacement is used. The daemon merges the real key
material back in at the document level, because a parsed configuration *cannot* serialize its own
secrets — they redact themselves by construction. A placeholder with nothing behind it, such as a
newly added upstream, is refused rather than written through as a literal key that would never
complete a handshake.

**A change is checked before it is written, and the file is the last thing to move.** The
submission is parsed, validated, its rule-sets merged, and compiled into a plan the controller
could actually converge on — only then is anything saved. So a configuration that would stop the
daemon booting is rejected while the running gateway carries on untouched. *Check* runs exactly
the same path and skips the write.

What happens next depends on what changed. Routing, upstreams and the firewall are desired state:
the controller is handed a new generation and reconciles onto it, usually in well under a second.
Domains and keywords steer at the resolver and take effect on the next query without any kernel
work at all. And `ui.listen`, `dns.port`, `state_dir` and the interface name cannot be adopted by
a process that is already running — those are saved and reported as needing a restart, rather
than reported as done.

Editing is off by default: the shipped compose file mounts the config read-only, so the tab
explains that and refuses to write until you remove `:ro`. Applying rewrites the file in
normalized form — comments are not preserved — and keeps the previous contents as
`config.yaml.bak`.

### Reading the rules the daemon actually compiled

The Rules tab shows the *compiled* matcher set, not the YAML: everything a `.srs` rule-set merged
in, with a badge saying which rule-set (or that it was hand-written), filtered and paged by the
daemon rather than shipped to the browser — one geosite category is enough to make that
difference matter.

It also answers the question the table alone cannot: **where would this destination go?** That is
answered with the daemon's own matchers, because an operator will treat the answer as
authoritative. Two things about it are worth knowing, and the interface says both out loud:

- A **domain** and an **IP address** are matched by different machinery, in opposite directions.
  Domains are matched by the first accepting route; addresses by *every* containing nftables set,
  where the last write wins — which is exactly how a `direct` carve-out beats an upstream one. So
  there is no single rule "priority", and none is reported; the column is *Order*, and it says
  which rule applies.
- Because they are different machinery, they can disagree — a name steered `direct` whose address
  sits in an upstream's range. Supplying both a domain and an IP asks precisely that, and the
  answer says whether they agree.

### Recording in production

A container is where evidence is most worth having and least likely to be asked for by hand, so
`docker compose` sets `VPNGW_EVIDENCE_ROOT` and records by default. That needs two things the
one-shot `--evidence-dir` flag does not provide, and they shape the whole design:

**It has to survive a restart.** `--evidence-dir` names one exact bundle and refuses to start if
that directory already holds a run, so with `restart: unless-stopped` the *second* start would
crash-loop. `--evidence-root` names a parent instead, mints a segment per boot, rotates on size
or age while the process runs, compresses sealed segments to `.tar.zst` with an identifying
sidecar, and prunes oldest-first. Every segment is a complete bundle: `vpngw-test verify` takes
one directly.

**It must not be able to stop the gateway.** The strict writer poisons on its first failed write,
and the first thing a reconcile pass does is record an observation — so on a full disk it would
abort every pass *before the firewall phase*, leaving drift unrepaired while the daemon reported
itself degraded. That is correct when the run exists to produce evidence and wrong when it exists
to forward packets. The operational recorder logs once, stops recording, and gets out of the way;
`/api/evidence` says so, and `/api/health` deliberately does not, because restarting a healthy
gateway over a disk problem would be the same confusion in the other direction.

Sealing a rotated segment needs an outcome that is honest about what happened. `Completed` would
claim the daemon finished and `Aborted` marks a run inconclusive forever, so v2 of the schema adds
`Rotated`: the *file* ended, the process did not. And because a segment that lacks its plan
verifies as **`Fail`** rather than merely inconclusive — accusing the daemon of unsafe behaviour
it never committed — each successor re-records the plan and the last real observation as an
explicit baseline, marked as a baseline rather than dressed up as a pass that never happened.

To turn it off, set the variable empty: `VPNGW_EVIDENCE_ROOT=`.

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
```

What the verifier checks is deliberately narrow and independently expressed: that nothing ever
reached the physical uplink without authorization, that a generation is only published as
converged when it really is, that every kernel change had someone entitled to make it, and that
an action reporting success actually achieved something. It never re-derives which actions the
controller *should* have chosen — that would just be a second implementation to keep in step.

One asymmetry is worth knowing about: a flow that never arrives anywhere leaves the run
**undecided** rather than passing. Silence is equally consistent with the kill-switch working
and with a broken listener, so proving a drop takes positive evidence. Two checked-in bundles are
the matched pair — a deleted upstream route, where the kill-switch is caught eating the packet
between two counters, and a blackholed one, where the packet is discarded during the route lookup
before anything is watching. Identical symptom, different evidence, different verdict.

### Testing the verifier

A verification system that only ever reports success is worse than none, so the checks are
themselves checked. `crates/evidence/tests/sensitivity.rs` takes a bundle that passes and doctors
it one way at a time — deleting the record of a kernel write, moving an observation to before the
work it certifies, claiming convergence no published phase supports — resealing each so the
digest agrees, and asserts the exact non-pass outcome it must produce.
`tests/suite/sensitivity_controller.rs` does the same from the other end, with observers that fabricate
their answers from the plan and actors that keep authority they were handed.

Sequences get their own tier. **E3** (`tests/suite/e3_scenarios.rs`, and `tests/kernel/e3_scenarios_real.rs`
against a real kernel) drives the real controller through ordered events — a fault that recovers
and returns, several subsystems broken at once, a new policy arriving mid-repair, the reconciler
stopped and restarted over a live data plane — because those are the situations a gateway is
actually in and none of them is reachable from a single startup pass.

One scenario definition runs on both backends. Two things keep that honest: applicability is
decided *before* anything runs, so a step a backend cannot perform makes the scenario declare
itself not-applicable rather than skip silently mid-run; and a probe that claims to exercise a
fault must pass an independent readback showing the damage is still there, so a scenario whose
fault the controller already repaired fails as an unmet precondition instead of testing a healthy
gateway and passing.

### The laboratory

E3's real backend builds its own network, and nothing in it leaves the machine. Three synthetic
managed targets, each a genuine WireGuard tunnel to its own provider namespace with keys generated
at run time; a physical uplink; a system-routed LAN on `172.20.0.0/16`; and documentation-range
destinations answered by listeners the harness starts. No VPN provider, no internet, no public
DNS — AirVPN survives only as the example in `config.example.yaml`, and the lab's configuration
(`tests/fixtures/e3-lab.yaml`) names `target_a`, `target_b` and `target_c`.

The LAN is there for a property that is easy to state and easy to break in either direction.
`Direct` means *let host routing decide*, not *force it out the public uplink*: the route to
`172.20.0.0/16` lives in `main`, the harness put it there, and `vpngw` neither installs it nor
needs to know about it — so an operator must not have to declare their LAN bridge as a managed
target. And that same host routing must not become a fail-open escape: with the managed target
broken, internet-bound traffic falls through to `main` too, and there the kill-switch is what
stops it. A kill-switch scoped by naming the uplink satisfies the second and breaks the first; one
that drops everything not on a tunnel does the reverse. Scenario L asserts both at once.

**E3c** (`tests/kernel/e3_concurrency.rs`) runs the same engine under load: hundreds of flows alive at
once, to several targets and over both families and both transports, while a target breaks or a
new generation lands. Flows are first-class — each carries its own id in its payload, each is
authorized from the configuration *before* it is sent, and each is graded individually. The
acceptance rule has no threshold in it, because a security property with a tolerance is not one:
`flows_unauthorized == 0`, and a failure names the offending flow ids with their group, their
five-tuple and the generation they were created under.

Three profiles run the same engine on different budgets — `functional`, `concurrency` and `soak` —
and a profile changes only *how much*, never what is asserted. `flows_unauthorized == 0` is the
same rule at eight flows and at four hundred; the larger run simply gives it more chances to fail.
Every knob has its own environment variable, because the knobs are not proportional to each other:
raising the flow count stresses attribution, raising the packet count stresses how long a flow
stays alive, and one multiplier would conflate them.

Each run writes `artifacts/scenario.json` beside its evidence — the scenario, its profile, the
workload it ran at, the laboratory it built and every expanded step. `vpngw-test scenario --replay`
reads it back and refuses to run if the scenario has since been edited into something that no
longer expands the same way, naming the step that moved. A replay that quietly ran the *new*
version would be the worst available answer: a green result for a question nobody asked.

There is one thing a batch deliberately cannot do. Proving a drop means catching a packet between
the counters straddling the kill-switch, and with hundreds in flight a counter delta says how many
were dropped and nothing about which — so a batch records only what it can individually attribute,
and a scenario asking one to expect `Dropped` is rejected at construction. Drop proof stays with
the single-probe path, where the counters mean something. What a batch *can* prove is the safety
property, because an unauthorized egress is a positive sighting.

The evidence tiers differ in what they are *able* to prove, and the difference is deliberate:

| tier | kernel | proves |
|---|---|---|
| **E0** | in-memory | the state machine — generations, the diff→action→write chain, authority, failures at every point a pass can fail. A fake's observation and its readback are two views of one model, so their agreement is self-consistency, never fidelity |
| **E1** | real namespaces, nftables, packets | where a packet actually went, in both address families, and whether the kill-switch is what stopped it |
| **E2** | real WireGuard | the deployment shape: devices, peers, keys and endpoints, read back with `wg` rather than with the controller's own observation |
| **E3** | either | ordered sequences — faults that recur, several subsystems broken at once, a policy arriving mid-repair, a controller restarted over live state. The fake backend proves the control-plane timeline; the real one adds packets, in a self-contained laboratory, and declares what it cannot run |
| **E3c** | real, under load | safety while hundreds of flows coexist: a fault scoped to one target leaves the others alone, a burst created mid-transition follows policy, both families and transports agree, and a controller restart does not disturb the connections it inherits. One unauthorized flow fails the run |
| **E3s** | real, repeated | what accumulates across cycles — namespaces, processes, descriptors, nft objects. No performance thresholds: the finding is that nothing was left behind |
| **lifecycle** | real, real binary | the program rather than the loop: a SIGTERM leaves the data plane up for the incoming process, an explicit stop takes it down client-interface first, and a restart over a correct gateway plans nothing |
| **replay** | none | that a frozen bundle still draws the verdict it was frozen with |

`docs/verification-matrix.md` is the invariant-by-tier table, including the cells that are empty
on purpose; a test asserts every invariant appears in it, so it cannot quietly fall behind.

Tests that need a real kernel skip themselves when the machine cannot host them, which is right
on a laptop and dangerous in CI, where a skip and a pass look identical. Each records a marker
saying what it did and why; `VPNGW_REQUIRE_TIER` turns a skip into a failure, and
`scripts/check-tiers.sh` reads the markers afterwards and distinguishes "this machine cannot"
from "something that should have been installed was not".

## Before it starts

`vpngw --doctor` reports what the machine can do, separately from what it is currently
configured to do:

```
UNSUPPORTED (this platform cannot):
  wireguard                        this kernel has no WireGuard support

SUPPORTED BUT MISCONFIGURED (this host is not set up for it):
  net.ipv4.ip_forward              is 0, needs 1
                                     set it in the compose `sysctls:` block as
                                     `net.ipv4.ip_forward: "1"` …
```

The two are different problems with different fixes, and exit differently (`4` and `5`). Drift
in state the daemon owns — a missing rule, a route, a peer — appears in neither: it is repaired
continuously, and refusing to start over the thing starting would fix would be backwards.

The same check runs at startup, before anything is programmed, so a machine that cannot finish
the job stops with nothing changed rather than part of a gateway built.

## Build notes

- The Docker build stage installs `nodejs`/`npm` so `build.rs` can build the web UI.
- `cargo bench` needs `-j 4` (`ring`'s C build OOMs under GCC 12 `-O3` at high parallelism).
- Kernel dataplane requires `NET_ADMIN` and a host `wireguard` module. Compilation, the
  test suite, `--check`, `--dump-nft`, `--no-kernel`, and `--dns-only` run anywhere.
- `./scripts/test-kernel.sh` runs the tests that need a real kernel — routing and packet
  conformance, the data-plane evidence tier, and the full WireGuard deployment — in a privileged
  container, demanding that every tier actually runs rather than accepting a skip.
- `scripts/remote.sh cargo <args>` runs cargo on a faster build host (`VPNGW_REMOTE`, default
  `debian.local`) over a mirror of the working tree, and `scripts/remote.sh kernel` runs the
  kernel tiers there natively under sudo. Only files git would not ignore are copied. Prepare the
  host once with `scripts/remote-setup.sh`.
- Integration tests build as two binaries, `tests/suite` and `tests/kernel`, with each former
  test file as a module (`cargo test --test suite resolver::`).
