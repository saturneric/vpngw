//! Device plane: WireGuard server + peer management.

pub mod keys;
pub mod server;
pub mod upstream;

use askama::Template;
use serde::{Deserialize, Serialize};

use crate::config::Config;

/// Rendering context for a WireGuard client `.conf`. The layout lives in
/// `templates/client.conf.txt` and is checked at compile time by Askama.
#[derive(Template)]
#[template(path = "client.conf.txt", escape = "none")]
struct ClientConf<'a> {
    private: &'a str,
    addrs: String,
    /// Resolver address(es) advertised to the client — the v4 gateway, plus the v6
    /// gateway when an IPv6 range is configured (e.g. `10.8.0.1, fd00:8::1`). Handing the
    /// client a v6 resolver signals IPv6 is active on the link, which some clients
    /// (notably macOS) use when deciding whether to originate IPv6 at all.
    dns: String,
    server_pub: String,
    preshared_key: Option<&'a str>,
    endpoint: String,
    port: u16,
}

/// A managed client device (WireGuard peer).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Peer {
    /// Public key — the stable unique identity of the peer.
    pub public_key: String,
    /// Human-friendly name.
    pub name: String,
    /// Client private key, kept so we can (re)generate the client config/QR.
    /// `None` if the client generated its own key and only handed us the public one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    /// Optional per-peer pre-shared key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    /// Assigned tunnel IPv4 (host address, no prefix), e.g. `10.8.0.2`.
    pub address: String,
    /// Assigned tunnel IPv6 (host address), if the server has an IPv6 range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address6: Option<String>,
    /// Whether the peer is currently configured on the interface.
    pub enabled: bool,
    /// Creation time (unix seconds).
    pub created_at: i64,
}

impl Peer {
    /// Render a WireGuard client `.conf` for this peer.
    ///
    /// `server_private_key` is the base64 server key (materialized from state);
    /// only its derived public key ends up in the client config.
    ///
    /// `AllowedIPs = 0.0.0.0/0, ::/0` routes all the device's traffic into the
    /// gateway, which then applies split routing. DNS points at the gateway's
    /// filtering resolver.
    pub fn client_config(&self, cfg: &Config, server_private_key: &str) -> anyhow::Result<String> {
        let private = self.private_key.as_deref().ok_or_else(|| {
            anyhow::anyhow!("peer {} has no stored private key; config can't be generated", self.name)
        })?;
        let server_pub = keys::KeyPair::public_from_private(server_private_key)?;

        let mut addrs = format!("{}/32", self.address);
        if let Some(a6) = &self.address6 {
            addrs.push_str(&format!(", {a6}/128"));
        }

        // Advertise the v4 resolver, plus the v6 resolver when the gateway has an IPv6 range.
        let mut dns = cfg.dns_listen().ip().to_string();
        if let Some(s6) = cfg.dns_listen6() {
            dns.push_str(&format!(", {}", s6.ip()));
        }

        let endpoint = cfg
            .server
            .wg
            .public_endpoint
            .clone()
            .unwrap_or_else(|| cfg.gateway4().0.to_string());

        let conf = ClientConf {
            private,
            addrs,
            dns,
            server_pub,
            preshared_key: self.preshared_key.as_deref(),
            endpoint,
            port: cfg.server.wg.listen_port,
        };
        Ok(conf.render()?)
    }

    /// Render the client config as an SVG QR code (for the web UI / terminal).
    pub fn client_config_qr_svg(&self, cfg: &Config, server_private_key: &str) -> anyhow::Result<String> {
        use qrcode::render::svg;
        use qrcode::QrCode;
        let conf = self.client_config(cfg, server_private_key)?;
        let code = QrCode::new(conf.as_bytes())?;
        let svg = code
            .render::<svg::Color>()
            .min_dimensions(240, 240)
            .quiet_zone(true)
            .build();
        Ok(svg)
    }
}

#[cfg(test)]
mod render_tests {
    use super::*;

    fn render(preshared_key: Option<&str>) -> String {
        ClientConf {
            private: "PRIV",
            addrs: "10.8.0.2/32, fd00::2/128".into(),
            dns: "10.8.0.1".into(),
            server_pub: "SPUB".into(),
            preshared_key,
            endpoint: "vpn.example.com".into(),
            port: 51820,
        }
        .render()
        .unwrap()
    }

    #[test]
    fn matches_legacy_without_psk() {
        let expected = "[Interface]\nPrivateKey = PRIV\nAddress = 10.8.0.2/32, fd00::2/128\nDNS = 10.8.0.1\n\n[Peer]\nPublicKey = SPUB\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n";
        assert_eq!(render(None), expected);
    }

    #[test]
    fn matches_legacy_with_psk() {
        let expected = "[Interface]\nPrivateKey = PRIV\nAddress = 10.8.0.2/32, fd00::2/128\nDNS = 10.8.0.1\n\n[Peer]\nPublicKey = SPUB\nPresharedKey = PSK\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n";
        assert_eq!(render(Some("PSK")), expected);
    }
}

#[cfg(test)]
mod peer_tests {
    use super::*;
    use crate::wg::keys::KeyPair;

    fn cfg() -> Config {
        Config::load(std::path::Path::new("config.example.yaml")).unwrap()
    }

    fn peer(private_key: Option<String>, address6: Option<String>) -> Peer {
        Peer {
            public_key: "PUB".into(),
            name: "dev".into(),
            private_key,
            preshared_key: None,
            address: "10.8.0.7".into(),
            address6,
            enabled: true,
            created_at: 0,
        }
    }

    #[test]
    fn client_config_requires_private_key() {
        let cfg = cfg();
        let server_key = KeyPair::generate().private;
        let err = peer(None, None).client_config(&cfg, &server_key).unwrap_err();
        assert!(err.to_string().contains("no stored private key"));
    }

    #[test]
    fn client_config_v4_only_omits_v6_address() {
        let cfg = cfg();
        let server_key = KeyPair::generate().private;
        let p = peer(Some(KeyPair::generate().private), None);
        let conf = p.client_config(&cfg, &server_key).unwrap();
        assert!(conf.contains("Address = 10.8.0.7/32"));
        assert!(!conf.contains("/128"), "no v6 address expected");
    }

    #[test]
    fn client_config_includes_v6_when_present() {
        let cfg = cfg();
        let server_key = KeyPair::generate().private;
        let p = peer(Some(KeyPair::generate().private), Some("fd00:8::7".into()));
        let conf = p.client_config(&cfg, &server_key).unwrap();
        assert!(conf.contains("Address = 10.8.0.7/32, fd00:8::7/128"));
        // The v6 resolver is advertised too, so the client treats IPv6 as active.
        assert!(conf.contains("DNS = 10.8.0.1, fd00:8::1"), "v6 resolver advertised: {conf}");
    }

    #[test]
    fn client_config_dns_v4_only_without_v6_range() {
        // No server v6 range → only the v4 resolver is advertised.
        let mut cfg = cfg();
        cfg.server.wg.address6 = None;
        let server_key = KeyPair::generate().private;
        let conf = peer(Some(KeyPair::generate().private), None)
            .client_config(&cfg, &server_key)
            .unwrap();
        assert!(conf.contains("DNS = 10.8.0.1\n"));
        assert!(!conf.contains("fd00:8::1"));
    }

    #[test]
    fn client_config_uses_derived_server_public_key() {
        let cfg = cfg();
        let server_key = KeyPair::generate().private;
        let server_pub = KeyPair::public_from_private(&server_key).unwrap();
        let conf = peer(Some(KeyPair::generate().private), None)
            .client_config(&cfg, &server_key)
            .unwrap();
        assert!(conf.contains(&format!("PublicKey = {server_pub}")));
        assert!(conf.contains("DNS = 10.8.0.1"));
    }

    #[test]
    fn client_config_endpoint_falls_back_to_address_host() {
        let mut cfg = cfg();
        cfg.server.wg.public_endpoint = None; // fall back to address host
        let server_key = KeyPair::generate().private;
        let conf = peer(Some(KeyPair::generate().private), None)
            .client_config(&cfg, &server_key)
            .unwrap();
        // address is 10.8.0.1/24 → host 10.8.0.1, port from config.
        assert!(conf.contains("Endpoint = 10.8.0.1:51820"));
    }

    #[test]
    fn client_config_includes_psk_when_set() {
        let cfg = cfg();
        let server_key = KeyPair::generate().private;
        let mut p = peer(Some(KeyPair::generate().private), None);
        p.preshared_key = Some("PSKVALUE".into());
        let conf = p.client_config(&cfg, &server_key).unwrap();
        assert!(conf.contains("PresharedKey = PSKVALUE"));
    }

    #[test]
    fn qr_svg_renders() {
        let cfg = cfg();
        let server_key = KeyPair::generate().private;
        let svg = peer(Some(KeyPair::generate().private), None)
            .client_config_qr_svg(&cfg, &server_key)
            .unwrap();
        assert!(svg.contains("<svg"));
        assert!(svg.contains("</svg>"));
    }

    #[test]
    fn peer_serde_skips_none_optionals() {
        let json = serde_json::to_string(&peer(None, None)).unwrap();
        assert!(!json.contains("private_key"));
        assert!(!json.contains("preshared_key"));
        assert!(!json.contains("address6"));
        // Round-trips back.
        let back: Peer = serde_json::from_str(&json).unwrap();
        assert_eq!(back.address, "10.8.0.7");
        assert!(back.enabled);
    }
}
