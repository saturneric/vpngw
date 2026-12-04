# How vpngw works

This page explains vpngw in plain language. You don't need to be a network engineer to follow
it: if you know what a router, an IP address and a VPN are, that is enough. Technical terms are
explained the first time they appear. The exact reference material (command-line options, the
API) is at the end.

- [How vpngw works](#how-vpngw-works)
  - [1. What vpngw does](#1-what-vpngw-does)
  - [2. The big idea: let the kernel do the work](#2-the-big-idea-let-the-kernel-do-the-work)
  - [3. Desired state and current state](#3-desired-state-and-current-state)
  - [4. Safety first: blocked, never leaked](#4-safety-first-blocked-never-leaked)
  - [5. How traffic finds its way](#5-how-traffic-finds-its-way)
  - [6. DNS: why every lookup goes through vpngw](#6-dns-why-every-lookup-goes-through-vpngw)
  - [7. The web panel](#7-the-web-panel)
  - [8. Restarts and upgrades](#8-restarts-and-upgrades)
  - [9. How we check that it does the right thing](#9-how-we-check-that-it-does-the-right-thing)
  - [10. Checking your own setup](#10-checking-your-own-setup)
  - [11. Reference](#11-reference)
    - [Command line](#command-line)
    - [API](#api)
    - [Building and developing](#building-and-developing)

## 1. What vpngw does

Picture three groups of things:

- **Your devices**: phone, laptop, tablet. They connect to vpngw over **WireGuard**, a modern
  VPN protocol that is fast and built into Linux.
- **vpngw itself**, running on a Linux machine at home or on a server.
- **The internet**, which vpngw reaches in one of two ways: through a **VPN provider** (another
  WireGuard tunnel, for example to AirVPN), or **directly** through the machine's normal internet
  connection.

vpngw decides, for every connection from your devices, which way it leaves. By default
everything goes through the VPN provider. You can write **rules** that make some destinations go
direct (your bank, which may block VPNs, or local services) or through a different VPN provider
(for example one in another country).

## 2. The big idea: let the kernel do the work

The **kernel** is the core of Linux, the part that talks to the network hardware. It already
knows how to do everything a VPN gateway needs, and it does it very fast:

| Kernel feature              | What it does, in plain words                                                                                           |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| **WireGuard**               | builds the encrypted tunnels: one for your devices, one per VPN provider                                               |
| **nftables** (the firewall) | looks at each connection and sticks a **label** on it saying which way it should leave; also blocks what must not pass |
| **policy routing**          | the road signs: "connections with label A take the tunnel to provider A"                                               |

Many VPN setups pass every packet through an ordinary program, or chain several programs and
containers together. vpngw doesn't. It works like a manager who writes clear instructions for a
very fast worker: vpngw writes the firewall rules, tunnels and road signs into the kernel, and
then the kernel moves every packet by itself. vpngw never touches your traffic directly.

That has three good effects:

- **Speed.** Packets never leave the kernel, so the gateway is as fast as the machine allows.
- **Simplicity.** One program, one container, one config file.
- **Robustness.** If vpngw itself were briefly paused, the kernel would keep forwarding traffic
  with the rules it already has.

## 3. Desired state and current state

This is the heart of the design, and it is borrowed from **Kubernetes** (a popular system for
running server software). It's easiest to explain with a thermostat.

A thermostat has a **desired** temperature (what you set) and a **current** temperature (what
the thermometer reads). It doesn't heat on a timer and hope for the best. It keeps comparing the
two and only heats when they differ.

vpngw does the same with your network:

1. **Desired state.** vpngw reads `config.yaml` and your list of devices and works out exactly
   what the kernel *should* contain: which firewall rules, which tunnels, which road signs. This
   is called the **plan**.
2. **Current state.** vpngw reads what the kernel *actually* contains right now. It never
   assumes or guesses: if it didn't read something from the kernel, it treats it as unknown.
3. **Compare and fix.** It compares the two lists and fixes only the differences. If one
   firewall rule is missing, it adds that one rule; it doesn't tear everything down and rebuild.

```
config.yaml + devices ──► the plan (what should be there)
the kernel            ──► a reading (what is there)
compare the two       ──► fix only what differs ──► the kernel
```

This loop runs:

- **straight away** whenever something changes: you add a device, edit the config, or a rule
  list is updated;
- **every 60 seconds** as a safety net, so if something or someone changes the network behind
  vpngw's back, it is put back within a minute;
- **at startup**: starting up is just the first pass of the same loop, so a fresh boot and a
  repair follow exactly the same safe steps.

Each version of the plan has a number (a **generation**). The dashboard shows two numbers: the
newest plan vpngw has accepted, and the newest plan the kernel was last *proven* to match. When
they are equal, the gateway is doing exactly what your config says.

vpngw is also careful about what it removes. It only ever deletes things it can prove it created
itself (its own firewall table, its own tunnels, its own road signs). Anything else it finds,
such as rules added by you or by other software, it reports and leaves alone.

## 4. Safety first: blocked, never leaked

A VPN gateway has one job that matters more than speed: traffic meant for the VPN must never
quietly leave through your normal internet connection, where it would show your real address.
This is called a **leak**. vpngw is built to **fail closed**: when something is wrong, traffic is
blocked rather than leaked.

Three things make that work:

- **The kill-switch.** A firewall rule that drops any traffic that should go through a tunnel but
  can't. If your VPN provider goes down, your devices lose internet access instead of silently
  switching to your real connection.
- **The order of setup.** vpngw always sets things up in the same order: firewall first, then the
  road signs, then the provider tunnels, then their routes, and **the interface your devices
  connect to last**. Your devices can't connect until the protection is in place. If the firewall
  can't be installed, vpngw stops and installs nothing else.
- **A missing road sign is caught by the firewall.** If a route disappears, the traffic doesn't
  escape: it falls through to the kill-switch and is dropped.

So the promise is: when vpngw has finished applying your config, traffic goes where your config
says. While it is still working on it, or if something is broken, you may lose your connection,
but traffic never leaves by a route you didn't allow.

## 5. How traffic finds its way

Every rule in `config.yaml` says where some traffic should go (`to: direct` or `to:` the name of
one of your VPN providers) and what it matches:

| Matcher           | Example                   | Matches                                                  |
| ----------------- | ------------------------- | -------------------------------------------------------- |
| `cidrs`           | `192.168.0.0/16`          | a range of IP addresses                                  |
| `domains`         | `github.com`              | that name and everything under it, like `api.github.com` |
| `domain_keywords` | `steam`                   | any name containing that word                            |
| `domain_regexes`  | `^r[0-9]+\.example\.com$` | names matching a pattern                                 |
| `rule_sets`       | a URL ending in `.srs`    | a ready-made list of domains and ranges (see below)      |

Everything that matches no rule goes to `routing.default`, which is usually your VPN provider.

**Matching by IP address** is simple: the kernel's firewall checks the address against each
rule's list. If an address is in both a `direct` list and a provider's list, **direct wins**.

**Matching by name** needs one extra step, because packets only carry addresses, not names.
That's where DNS comes in (the next section). When a device looks up a name that matches a rule,
vpngw adds the answer's addresses to that rule's list in the firewall, for as long as the answer
is valid. From then on, packets to those addresses get the right label.

If several name rules match, the **most specific one wins**: a rule for `mask.icloud.com` beats
a rule for `icloud.com`, whichever way each one points. Keywords and patterns are only used when
no domain rule matches.

A short example. Your config says `default: airvpn`, and has a rule sending `github.com` direct.

1. Your laptop asks "what is the address of `github.com`?" vpngw answers (say `140.82.121.4`)
   and, because `github.com` matches the direct rule, adds that address to the direct list.
2. The laptop connects to `140.82.121.4`. The firewall sees the address is on the direct list
   and labels the connection "direct".
3. The road signs send "direct" connections out through the normal internet connection.
4. A connection to any other site gets no label, so it follows the default and goes through the
   AirVPN tunnel.

**Rule sets.** Instead of typing hundreds of domains yourself, you can point a rule at a
ready-made list, such as "all Netflix domains" or "all Apple domains". vpngw reads lists in
sing-box's `.srs` format (for example from the community *geosite* collections), saves a copy so
it still works offline, and downloads a fresh copy on a schedule (daily by default).

Run `vpngw --explain-route <IP>` to see, step by step, which way one address would go and why.
The **Rules** tab in the web panel can answer the same question for a name, an address, or both.

## 6. DNS: why every lookup goes through vpngw

**DNS** is the internet's phone book: it turns names like `github.com` into addresses. vpngw runs
its own DNS service, and the firewall redirects **every** DNS lookup from your devices to it,
even from a device or app that has hard-coded another server such as `8.8.8.8`. There are three
reasons:

- name-based rules only work if vpngw sees the lookups (see above);
- you get a **per-device log** of which names each device looked up;
- your lookups are forwarded over encrypted DNS (**DoH**, DNS over HTTPS) to servers you choose
  in `dns.upstreams`, not to whoever your devices would otherwise ask.

If an upstream DNS server returns a "blocked" answer (`0.0.0.0`), vpngw passes it on to the
device but never adds it to a routing list.

## 7. The web panel

The panel is deliberately simple. It has four tabs:

- **Dashboard.** Whether the gateway is actually doing what your config says (this comes first,
  because traffic graphs look the same whether the protection works or not), plus your devices,
  live traffic, open connections and each device's DNS log. Add a device by typing a name and
  pressing **Add**; scan the QR code with the WireGuard app.
- **Rules.** The rules as vpngw actually uses them, including everything merged in from rule
  sets, with a label showing where each entry came from. You can also ask "where would this name
  or address go?"
- **System.** The detail behind the dashboard: what the controller is doing, anything it found
  wrong and is repairing, and the state of each VPN provider tunnel.
- **Config.** View and edit `config.yaml` in the browser.

**Editing the config safely.** Your private keys are shown as `<redacted>`. Leave that text as it
is and the existing key is kept; type a new key to replace it. When you press **Apply**, vpngw
first checks the new config completely (it even works out the full plan) and only saves the file
if that succeeds, so a mistake can't stop the gateway from starting next time. The old file is
kept as `config.yaml.bak`. Comments in the file are not preserved. Most changes take effect within
a second. A few (`ui.listen`, `dns.port`, `dns.upstreams`, `state_dir`, the interface name) need a
restart, and the panel tells you so. If you mount the config folder read-only (`:ro` in
`docker-compose.yml`), the panel explains that and refuses to save.

**Login.** By default the panel has no login, so keep it reachable only from your own devices
(the shipped compose file publishes it on the host's `127.0.0.1` only; your devices reach it
through the VPN at `http://10.8.0.1:51821`). For a login, enable passkeys as described in the
README. Nothing is locked until the first passkey is registered, so you can't lock yourself out
by turning it on.

## 8. Restarts and upgrades

In Docker, the tunnels and firewall live inside the container's own network space, so **every
container restart rebuilds the gateway from scratch**. That takes a few seconds, during which
your devices have no connection (blocked, not leaked). They reconnect on their own afterwards.
Device keys are kept in the `vpngw-state` volume, so device configs keep working.

`scripts/update.sh` makes upgrades safe:

1. it builds the new version under a new name, keeping the old one;
2. it checks the new version against your current config;
3. it switches over and watches the health check (and a real DNS lookup);
4. if the new version isn't healthy within 60 seconds (`HEALTH_TIMEOUT`), it **switches back
   automatically**.

The version in use is recorded in `.env` (copy `.env.example` the first time).

## 9. How we check that it does the right thing

Since an AI wrote the code, "it seems to work" isn't good enough. vpngw has its own system for
checking its behaviour, and it can also record what it does in production.

**The recording.** vpngw can keep a **flight recorder**: a log of what it wanted, what it saw in
the kernel, what it decided and what it changed. A recording is a folder of plain files (a
**bundle**), and the config inside has its keys already removed. The shipped compose file records
by default into the `vpngw-state` volume, rotating and compressing old recordings and deleting
the oldest when it reaches 2 GB. Set `VPNGW_EVIDENCE_ROOT=` (empty) to turn it off. If the disk
fills up, recording simply stops; the gateway keeps working.

**The checker.** A separate program, `vpngw-test verify <bundle>`, reads a recording later,
anywhere, without anything running, and checks a set of rules ("invariants"), for example:

- nothing left through your normal internet connection without permission;
- the firewall protection was in place before your devices could connect;
- every change to the kernel was made by a part of vpngw allowed to make it;
- vpngw only claimed it had finished applying your config when it really had.

The checker is built so it **cannot** reuse vpngw's own logic, so it can't simply agree with
vpngw's mistakes. Its answer is one of *pass*, *fail*, *unusable evidence* or *undecided*.
Silence counts as *undecided*, not *pass*: if a test packet never arrived anywhere, that could
mean the kill-switch worked or that the test was broken, so proving a block needs positive
evidence (firewall counters showing the packet was dropped by the kill-switch).

A *pass* means "no rule was broken". It does not mean "everything worked". For example, a run
where the firewall couldn't be installed, so vpngw safely did nothing else, is an honest pass.
So the report always prints the operational result beside the verdict.

**The tests.** The test suite runs at several levels, each able to prove more than the last:

| Level     | Runs on                                                      | What it proves                                                                                                            |
| --------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------- |
| E0        | a simulated kernel                                           | the decision logic: plans, repairs, what happens when any step fails                                                      |
| E1        | a real kernel, in isolated network spaces, with real packets | where packets actually go, and that the kill-switch is what stops them                                                    |
| E2        | the same, with real WireGuard                                | the full setup, built from nothing exactly as on a fresh machine                                                          |
| E3        | either                                                       | sequences: failures that come and go, several things broken at once, a config change in the middle of a repair, a restart |
| E3c       | a real kernel, under load                                    | hundreds of connections at once; a single connection leaving the wrong way fails the run                                  |
| lifecycle | the real program                                             | restarts, clean shutdowns, and that a restart over a correct gateway changes nothing                                      |

The real-kernel levels build their own small laboratory network on the test machine, with fake
"VPN providers" and listeners, and nothing ever reaches the internet. The checker itself is
tested too: the suite deliberately damages correct recordings in many ways and confirms the
checker catches each one.

## 10. Checking your own setup

- `vpngw --doctor` tells you whether your machine can run the gateway and, if not, what to
  change, keeping "this machine can't" (for example, no WireGuard in the kernel) separate from
  "this machine isn't set up for it" (for example, IP forwarding is off).
- vpngw runs the same check before it starts, so a machine that can't do the job is left
  untouched instead of half set up.
- `/api/health` (and the container's health status) reports whether the gateway has finished
  applying your config and every part is up. Right after a start it can take up to a minute to
  turn healthy.
- `vpngw --explain-route <IP>` and the **Rules** tab show which way traffic would go.
- `docker logs vpngw` shows what vpngw is doing. Set `VPNGW_LOG=debug` for more detail.

## 11. Reference

### Command line

Inside Docker, run these as `docker exec vpngw vpngw <option>`.

```
vpngw --config PATH        run the gateway (needs NET_ADMIN and the wireguard module)
vpngw --check              check the config and exit (offline, no rule-set download)
vpngw --doctor             report what this machine can and cannot do (exit 4 / 5)
vpngw --health-check       ask the running gateway whether it is healthy (exit 0 if so)
vpngw --version            print the version and the git commit it was built from
vpngw --dump-nft           print the firewall rules that would be applied
vpngw --explain-route IP   show which way an address goes, step by step
                           (--port N to include DNS redirection, --pinned-mark M for an
                            already-open connection)
vpngw --no-kernel          run DNS + API only, without touching the kernel (development)
vpngw --dns-only           run only the DNS service (development)
vpngw --teardown-on-exit   remove everything from the kernel when stopping
vpngw --reset-passkeys     delete all passkeys and reopen the panel
vpngw --evidence-dir DIR   record one verification bundle for this run
vpngw --evidence-root DIR  keep rotating recordings under DIR (what Docker uses)
```

The config path defaults to `/etc/vpngw/config.yaml` (also `VPNGW_CONFIG`).

`vpngw-test verify <bundle>` checks a recording. Exit codes: `0` pass, `1` fail, `2` unusable
evidence, `3` undecided. `--strict` treats undecided as a failure; `--require-real` rejects a
pass from a simulated kernel; `--require-data-plane` one that never saw a packet;
`--require-converged` one that didn't finish applying its config.

### API

Served on `ui.listen` (default port `51821`). If passkey login is on and a passkey exists,
everything except `/api/health` and the login routes needs a session cookie.

| Route                                                          | What it returns or does                                                              |
| -------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| `GET /api/health`                                              | 200 when the gateway has finished applying the config and every part is up, else 503 |
| `GET /api/controller`                                          | full controller status: both generations, anything found wrong, failed steps         |
| `GET /api/status`                                              | summary: interfaces, providers, default route, DNS, counts                           |
| `GET /api/rules`                                               | the compiled rules                                                                   |
| `GET /api/rules/lookup?domain=…&ip=…`                          | where a name and/or an address would go, and whether the two agree                   |
| `GET /api/plan`                                                | the current plan (keys reduced to public keys and yes/no flags)                      |
| `GET /api/evidence`                                            | the state of the flight recorder                                                     |
| `GET /api/peers`                                               | your devices (never their keys)                                                      |
| `POST /api/peers {name}`                                       | add a device; the only response that contains a key                                  |
| `DELETE /api/peers/{pubkey}`                                   | remove a device                                                                      |
| `POST /api/peers/{pubkey}/enabled {enabled}`                   | turn a device on or off                                                              |
| `PATCH /api/peers/{pubkey} {name}`                             | rename a device                                                                      |
| `GET /api/peers/{pubkey}/config`, `/qr`                        | the device's WireGuard config file, or its QR code                                   |
| `GET /api/peers/{pubkey}/dns`                                  | the device's recent DNS lookups                                                      |
| `GET /api/wg/stats`                                            | per-device WireGuard handshakes and traffic                                          |
| `GET /api/connections`                                         | open connections, with device, name and the way each one left                        |
| `GET /api/traffic`, `/api/traffic/history?window=10m\|1h\|24h` | throughput now, and recently                                                         |
| `GET /api/config`                                              | the config, keys shown as `<redacted>`                                               |
| `POST /api/config/validate`, `POST /api/config/apply`          | check a new config; check, save and apply it                                         |
| `GET /api/version`                                             | version and git commit                                                               |

Changes to devices only answer success once the kernel has them; `503` means "saved, still being
applied". Device public keys contain `/`, `+` and `=`, so URL-encode them
(`encodeURIComponent`).

### Building and developing

- `cargo build` builds everything, including the web panel (needs Node.js);
  `VPNGW_SKIP_WEB_BUILD=1` skips the panel for a faster Rust-only build.
- Develop the panel against a running daemon:
  `cargo run -- --config config.dev.yaml --no-kernel`, then `cd web && npm install && npm run dev`
  (Vite on `:5173`, forwarding `/api` to `:51821`).
- `cargo test` runs everything that needs no special permissions. `./scripts/test-kernel.sh` runs
  the real-kernel levels in a privileged container and fails if any level skips itself.
- `scripts/remote.sh cargo <args>` runs cargo on a faster machine (set `VPNGW_REMOTE` to its ssh
  name) over a copy of the working tree; `scripts/remote-setup.sh` prepares that machine once.
- `cargo bench -j 4`: `-j 4` is needed, because building `ring` runs out of memory with more
  parallel jobs.
- Integration tests are two binaries, `tests/suite` (no privileges) and `tests/kernel` (root);
  pick tests with e.g. `cargo test --test suite resolver::`.
