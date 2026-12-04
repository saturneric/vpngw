# vpngw — a kernel-first personal VPN gateway

vpngw is one small Rust program that turns a Linux box into a personal VPN gateway:

- **Your devices connect to it** with WireGuard (add a device in the web panel, scan the QR code).
- **It sends their traffic out through your VPN provider** (any WireGuard provider, e.g. AirVPN),
  with **split routing**: chosen domains or IP ranges can go out directly or through a different
  tunnel instead.
- **It answers their DNS**, logs queries per device, and uses the answers to steer traffic by
  domain.

If the VPN tunnel goes down, traffic is **blocked, not leaked** (fail-closed kill-switch).

> [!WARNING]
> **Please read before using: how this was made.** I designed vpngw. That covers the
> architecture, the idea of making the Linux kernel the first-class part of the gateway, and how
> the pieces fit together. I did not write the code by hand: AI coding agents wrote almost all of
> it, working from that design. I use it every day as my own home gateway and it has worked well
> for months, but it may still have bugs my setup never ran into.
>
> It is shared as-is, with no support promise. If you want to use it, test it on your own network
> first and check that traffic really goes where you expect (the dashboard and
> `vpngw --explain-route <IP>` help with that). Bug reports are welcome.

## The idea: kernel first

vpngw does not move packets itself. It **programs the Linux kernel** — kernel WireGuard,
nftables and policy routing — and the kernel forwards everything at native speed. vpngw is only
the control plane.

It works like a Kubernetes controller. Your `config.yaml` is the **desired state**. vpngw keeps
reading the **current state** back from the kernel, compares the two, and fixes only what
differs. It does this on every change and again every 60 seconds, so if something changes the
firewall or routes behind its back, it puts them back.

```
 devices ──WireGuard──▶ wg0 (kernel)
                          │  nftables marks each flow with its egress
         ┌────────────────┼──────────────────────────────────┐
         ▼ direct         ▼ rule for upstream B     ▼ everything else
   physical uplink    wgvpn1 ──▶ provider B    wgvpn0 ──▶ provider A (default)
```

The safety rule: the firewall goes in first and the device interface last. While vpngw is still
converging you might lose connectivity, but traffic never leaves through an egress you did not
allow.

## Compared with the old wg-easy + gluetun setup

vpngw replaces my earlier [wg-easy-gluetun](https://github.com/saturneric/wg-easy-gluetun)
stack (wg-easy, gluetun, AdGuard and sing-box in several containers), which I no longer update
regularly. It is one container and
one config file, and the data plane runs entirely in the kernel. It is also deliberately
smaller:

- **No gluetun.** There are no provider server lists or location names ("Netherlands"). Each
  upstream is a **plain WireGuard** tunnel with a fixed `ip:port` endpoint, which you copy from
  your provider's WireGuard config generator. OpenVPN is not supported.
- **No sing-box.** There are no proxy protocols. Only sing-box's `.srs` rule-set files are
  reused, so you can route by curated domain lists (e.g. geosite) without listing them yourself.
- **Linux only, kernel WireGuard only.** The host needs the `wireguard` kernel module, and the
  container needs `NET_ADMIN`. There is no userspace fallback.
- **A simple web panel.** Add and remove devices, show their QR codes and configs, see traffic,
  connections and DNS logs, inspect the routing rules, and edit the config. That's it.

## Quick start

You need a Linux host with Docker, and a WireGuard config from your VPN provider.

1. **Load WireGuard on the host:**
   ```sh
   sudo modprobe wireguard
   ```
2. **Create the config:**
   ```sh
   git clone https://github.com/saturneric/vpngw.git && cd vpngw
   mkdir config && cp config.example.yaml config/config.yaml
   ```
   In `config/config.yaml`, fill in these values from your provider's WireGuard config:
   - `upstreams[0].private_key`, `peer_public_key`, `preshared_key` (leave `""` if you have none)
   - `upstreams[0].endpoint`: the server's `ip:port`
   - `upstreams[0].address` (and `address6`, or delete that line): the tunnel address your
     provider gave you

   Then set `server.wg.public_endpoint` to the hostname or IP your devices will connect to.
3. **Start it:**
   ```sh
   docker compose up -d --build
   ```
   The first build takes a few minutes. Make sure UDP port `51820` reaches the host from where
   your devices are (port-forward it on your router if needed).
4. **Add a device:** open `http://127.0.0.1:51821` on the host, type a device name, click
   **Add**, and scan the QR code with the WireGuard app. Once connected, the panel is also at
   `http://10.8.0.1:51821` from that device.

To check a config without starting anything: `docker compose run --rm vpngw --check`.

## Configuration

Everything is in `config/config.yaml`. [`config.example.yaml`](config.example.yaml) has
comments for every option. The main parts:

- `server.wg`: the WireGuard server your devices connect to (address range, port, public
  endpoint). Its key is generated automatically.
- `upstreams`: one or more VPN provider tunnels.
- `routing.default`: where traffic goes when no rule matches: an upstream name, or `direct`.
- `routing.rules`: exceptions. Each rule says `to:` (`direct` or an upstream name) and matches
  by `cidrs`, `domains` (suffix match), `domain_keywords`, `domain_regexes` or `rule_sets`
  (sing-box `.srs` URLs).
- `dns.upstreams`: the DNS-over-HTTPS (or plain DNS) servers vpngw forwards to.

Devices are not in this file. They live in a small database in the `vpngw-state` volume and are
managed from the web panel.

## Security notes

- The web panel has **no login by default**. The compose file only publishes it on the host's
  `127.0.0.1`; your devices reach it through the VPN. Anyone who can reach port `51821` can add
  devices, so don't publish it to an untrusted network.
- For a login, put the panel behind an HTTPS reverse proxy on a domain name and enable passkeys:
  ```yaml
  ui:
    passkey:
      rp_id: vpngw.example.com
      origin: https://vpngw.example.com
  ```
  Restart, then register a passkey under **Config → Passkey login**. If you lose every passkey,
  `docker exec vpngw vpngw --reset-passkeys` clears them.

## Upgrading

```sh
git pull && cp -n .env.example .env && scripts/update.sh
```

`update.sh` builds a new image, checks it against your config, switches over, and **rolls back
automatically** if the new version is not healthy within 60 seconds. Expect a short interruption
while the container is replaced.

## Get help from an AI assistant

AI wrote this project, and AI is also a good way to learn it. Open the repository in an AI
coding assistant that can read a whole repository and ask things like:

- "Explain how vpngw decides which tunnel a website goes through."
- "Help me fill in `config/config.yaml` for my provider's WireGuard file." (Paste the file with
  its keys removed.)
- "My phone connects but has no internet. Here is `docker logs vpngw`. What's wrong?"
- "Add a rule so that `example.com` goes out directly, not through the VPN."

The assistant can read the code, [DESIGN.md](DESIGN.md) and the comments in
`config.example.yaml`, which explain far more than this page. **Never paste your private keys
into an AI chat.** Replace them with placeholders first.

## More

- [DESIGN.md](DESIGN.md): how the controller works, the CLI and API, the web panel, and how the
  gateway records and verifies its own behaviour.
- `vpngw --doctor` reports whether your host can run the gateway and what to fix if not.
- `vpngw --explain-route <IP>` shows, step by step, which way a destination would go.

## License

[MIT](LICENSE)
