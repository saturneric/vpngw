//! Mutable state store (SQLite): managed peers and persisted server keys.
//!
//! This is deliberately separate from the static `Config`: peers are created and
//! deleted at runtime through the API/UI, so they must not live in the hand-edited
//! YAML. The store also materializes the server's `auto` WireGuard key on first boot.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use ipnet::Ipv4Net;
use rusqlite::{params, Connection, OptionalExtension};

use crate::config::Config;
use crate::wg::keys::KeyPair;
use crate::wg::Peer;

pub struct Store {
    conn: Connection,
}

/// One registered passkey as stored.
#[derive(Debug, Clone)]
pub struct StoredPasskey {
    /// The credential id, base64url.
    pub id: String,
    pub name: String,
    /// The serialized `webauthn_rs::prelude::Passkey`.
    pub data: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

impl Store {
    /// Open (creating if needed) the state database under `state_dir`.
    pub fn open(state_dir: &Path) -> Result<Store> {
        std::fs::create_dir_all(state_dir)
            .with_context(|| format!("creating state dir {}", state_dir.display()))?;
        let conn = Connection::open(state_dir.join("peers.db"))?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS meta (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS peers (
                public_key    TEXT PRIMARY KEY,
                name          TEXT NOT NULL,
                private_key   TEXT,
                preshared_key TEXT,
                address       TEXT NOT NULL,
                address6      TEXT,
                enabled       INTEGER NOT NULL DEFAULT 1,
                created_at    INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS passkeys (
                id           TEXT PRIMARY KEY,
                name         TEXT NOT NULL,
                data         TEXT NOT NULL,
                created_at   INTEGER NOT NULL,
                last_used_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            "#,
        )?;
        Ok(Store { conn })
    }

    // --- server key persistence ---

    /// Return the server's private key (base64), generating and persisting one the
    /// first time when the config asks for `auto`.
    pub fn server_private_key(&self, cfg: &Config) -> Result<String> {
        use crate::config::Key;
        match &cfg.server.wg.private_key {
            Key::Literal(k) => Ok(k.clone()),
            Key::File(p) => Ok(std::fs::read_to_string(p)?.trim().to_string()),
            Key::Auto => {
                if let Some(k) = self.meta_get("server_private_key")? {
                    return Ok(k);
                }
                let kp = KeyPair::generate();
                self.meta_set("server_private_key", &kp.private)?;
                Ok(kp.private)
            }
        }
    }

    // --- passkey login (see api::auth) ---

    /// Every registered passkey. `data` is the library's serialized credential.
    pub fn passkeys(&self) -> Result<Vec<StoredPasskey>> {
        let mut st = self.conn.prepare(
            "SELECT id, name, data, created_at, last_used_at FROM passkeys ORDER BY created_at",
        )?;
        let rows = st.query_map([], |r| {
            Ok(StoredPasskey {
                id: r.get(0)?,
                name: r.get(1)?,
                data: r.get(2)?,
                created_at: r.get(3)?,
                last_used_at: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn passkey_count(&self) -> Result<usize> {
        let n: i64 = self.conn.query_row("SELECT COUNT(*) FROM passkeys", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    pub fn add_passkey(&self, id: &str, name: &str, data: &str, now: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO passkeys(id, name, data, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id, name, data, now],
        )?;
        Ok(())
    }

    /// Record a successful login: the credential's updated state (its signature counter) and
    /// when it was used.
    pub fn touch_passkey(&self, id: &str, data: &str, now: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE passkeys SET data = ?2, last_used_at = ?3 WHERE id = ?1",
            params![id, data, now],
        )?;
        Ok(())
    }

    /// Returns whether it existed.
    pub fn delete_passkey(&self, id: &str) -> Result<bool> {
        Ok(self.conn.execute("DELETE FROM passkeys WHERE id = ?1", [id])? > 0)
    }

    pub fn create_session(&self, token_hash: &str, now: i64, expires_at: i64) -> Result<()> {
        // Expired rows are dropped here rather than by a timer: logins are rare, so the table
        // stays small without anything running in the background.
        self.conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", [now])?;
        self.conn.execute(
            "INSERT INTO sessions(token_hash, created_at, expires_at) VALUES (?1, ?2, ?3)",
            params![token_hash, now, expires_at],
        )?;
        Ok(())
    }

    pub fn session_valid(&self, token_hash: &str, now: i64) -> Result<bool> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sessions WHERE token_hash = ?1 AND expires_at > ?2",
            params![token_hash, now],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<()> {
        self.conn.execute("DELETE FROM sessions WHERE token_hash = ?1", [token_hash])?;
        Ok(())
    }

    /// Forget every passkey and session — the recovery path (`--reset-passkeys`), which needs
    /// shell access to the host and so is the right bar for undoing a lockout.
    pub fn reset_auth(&self) -> Result<usize> {
        let n = self.conn.execute("DELETE FROM passkeys", [])?;
        self.conn.execute("DELETE FROM sessions", [])?;
        Ok(n)
    }

    // --- persisted fwmarks (auto-allocated per egress; see net::marks) ---

    /// The persisted fwmark for an egress `slot` (`"direct"` or an upstream name), if
    /// one has been allocated. Marks are stable across restarts so the idempotent
    /// policy rules don't leak on mark changes.
    pub fn get_fwmark(&self, slot: &str) -> Result<Option<u32>> {
        match self.meta_get(&format!("fwmark:{slot}"))? {
            Some(v) => Ok(Some(
                v.parse()
                    .with_context(|| format!("parsing persisted fwmark for {slot:?}: {v:?}"))?,
            )),
            None => Ok(None),
        }
    }

    /// Persist the allocated fwmark for an egress `slot`.
    pub fn set_fwmark(&self, slot: &str, mark: u32) -> Result<()> {
        self.meta_set(&format!("fwmark:{slot}"), &mark.to_string())
    }

    /// The persisted routing-table id for an upstream `slot`, if one has been allocated.
    /// Table ids are stable across restarts for the same reason marks are (see
    /// [`crate::net::tables`]).
    pub fn get_table(&self, slot: &str) -> Result<Option<u32>> {
        match self.meta_get(&format!("table:{slot}"))? {
            Some(v) => Ok(Some(
                v.parse()
                    .with_context(|| format!("parsing persisted table for {slot:?}: {v:?}"))?,
            )),
            None => Ok(None),
        }
    }

    /// Persist the allocated routing-table id for an upstream `slot`.
    pub fn set_table(&self, slot: &str, table: u32) -> Result<()> {
        self.meta_set(&format!("table:{slot}"), &table.to_string())
    }

    fn meta_get(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    fn meta_set(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES(?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    // --- peer CRUD ---

    pub fn list_peers(&self) -> Result<Vec<Peer>> {
        let mut stmt = self.conn.prepare(
            "SELECT public_key, name, private_key, preshared_key, address, address6,
                    enabled, created_at
             FROM peers ORDER BY created_at",
        )?;
        let rows = stmt
            .query_map([], row_to_peer)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn get_peer(&self, public_key: &str) -> Result<Option<Peer>> {
        Ok(self
            .conn
            .query_row(
                "SELECT public_key, name, private_key, preshared_key, address, address6,
                        enabled, created_at
                 FROM peers WHERE public_key = ?1",
                [public_key],
                row_to_peer,
            )
            .optional()?)
    }

    /// Create a new peer: generate its keypair and PSK, allocate the next free tunnel
    /// address, and persist it.
    pub fn create_peer(&self, cfg: &Config, name: &str) -> Result<Peer> {
        let kp = KeyPair::generate();
        let psk = crate::wg::keys::generate_preshared();
        let address = self.allocate_ipv4(cfg)?;
        let peer = Peer {
            public_key: kp.public,
            name: name.to_string(),
            private_key: Some(kp.private),
            preshared_key: Some(psk),
            address: address.to_string(),
            // v6 host mirrors the v4 host (e.g. 10.8.0.7 -> fd00:8::7); None when no v6 range.
            address6: ipv6_for(cfg, address).map(|ip| ip.to_string()),
            enabled: true,
            created_at: now_secs(),
        };
        self.insert_peer(&peer)?;
        Ok(peer)
    }

    fn insert_peer(&self, p: &Peer) -> Result<()> {
        self.conn.execute(
            "INSERT INTO peers(public_key, name, private_key, preshared_key, address,
                               address6, enabled, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                p.public_key, p.name, p.private_key, p.preshared_key, p.address,
                p.address6, p.enabled as i64, p.created_at
            ],
        )?;
        Ok(())
    }

    pub fn set_enabled(&self, public_key: &str, enabled: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE peers SET enabled = ?2 WHERE public_key = ?1",
            params![public_key, enabled as i64],
        )?;
        Ok(())
    }

    /// Rename a peer. Returns whether it existed. The name is presentation only — it is not part
    /// of the plan, so no kernel state follows it.
    pub fn rename_peer(&self, public_key: &str, name: &str) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE peers SET name = ?2 WHERE public_key = ?1",
            params![public_key, name],
        )?;
        Ok(n > 0)
    }

    pub fn delete_peer(&self, public_key: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM peers WHERE public_key = ?1", [public_key])?;
        Ok(())
    }

    /// Allocate the next free host address in the server's IPv4 subnet, skipping the
    /// gateway's own address and anything already assigned.
    fn allocate_ipv4(&self, cfg: &Config) -> Result<Ipv4Addr> {
        let net = Ipv4Net::from_str(&cfg.server.wg.address)
            .with_context(|| format!("parsing server.wg.address {}", cfg.server.wg.address))?;
        // The gateway always holds `.1` of the range, regardless of the host bits configured.
        let gateway = cfg.gateway4().0;

        let mut used = std::collections::HashSet::new();
        used.insert(gateway);
        for p in self.list_peers()? {
            if let Ok(ip) = Ipv4Addr::from_str(&p.address) {
                used.insert(ip);
            }
        }

        net.hosts()
            .find(|ip| !used.contains(ip))
            .ok_or_else(|| anyhow::anyhow!("no free addresses left in {}", net))
    }

    /// Assign an IPv6 host to every peer still missing one — peers created before v6
    /// support existed (or while no `server.wg.address6` was configured) carry a NULL
    /// `address6`. No-op when the server has no IPv6 range. Returns the count updated.
    pub fn backfill_ipv6(&self, cfg: &Config) -> Result<usize> {
        if cfg.gateway6().is_none() {
            return Ok(0);
        }
        let mut updated = 0;
        for p in self.list_peers()? {
            if p.address6.is_some() {
                continue;
            }
            let Ok(v4) = Ipv4Addr::from_str(&p.address) else { continue };
            if let Some(ip6) = ipv6_for(cfg, v4) {
                self.conn.execute(
                    "UPDATE peers SET address6 = ?2 WHERE public_key = ?1",
                    params![p.public_key, ip6.to_string()],
                )?;
                updated += 1;
            }
        }
        Ok(updated)
    }
}

/// The peer's IPv6 host, derived by giving it the same offset within the v6 range that
/// its IPv4 address has within the v4 range (so `10.8.0.7` -> `fd00:8::7`). This keeps a
/// device's two addresses aligned and makes v6 uniqueness follow from v4 uniqueness —
/// no separate scan needed. `None` when no `server.wg.address6` is configured.
fn ipv6_for(cfg: &Config, v4: Ipv4Addr) -> Option<Ipv6Addr> {
    let (gw6, _) = cfg.gateway6()?; // ::1 of the v6 range
    let gw4 = cfg.gateway4().0; //     .1 of the v4 range
    let offset = u32::from(v4).wrapping_sub(u32::from(gw4));
    Some(Ipv6Addr::from(u128::from(gw6).wrapping_add(offset as u128)))
}

fn row_to_peer(r: &rusqlite::Row<'_>) -> rusqlite::Result<Peer> {
    Ok(Peer {
        public_key: r.get(0)?,
        name: r.get(1)?,
        private_key: r.get(2)?,
        preshared_key: r.get(3)?,
        address: r.get(4)?,
        address6: r.get(5)?,
        enabled: r.get::<_, i64>(6)? != 0,
        created_at: r.get(7)?,
    })
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use tempfile::TempDir;

    fn example_cfg() -> Config {
        Config::load(Path::new("config.example.yaml")).unwrap()
    }

    fn store() -> (TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        (dir, store)
    }

    #[test]
    fn open_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        // Opening twice against the same dir must not error (CREATE TABLE IF NOT EXISTS).
        let _a = Store::open(dir.path()).unwrap();
        let _b = Store::open(dir.path()).unwrap();
    }

    // --- server key persistence ---------------------------------------------

    #[test]
    fn server_key_auto_is_generated_and_stable() {
        let (_d, store) = store();
        let cfg = example_cfg(); // private_key: auto
        let k1 = store.server_private_key(&cfg).unwrap();
        let k2 = store.server_private_key(&cfg).unwrap();
        assert_eq!(k1, k2, "auto key persists and is stable");
        // It's a valid 32-byte base64 WireGuard key.
        assert_eq!(crate::wg::keys::decode_key(&k1).unwrap().len(), 32);
    }

    #[test]
    fn server_key_auto_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = example_cfg();
        let first = {
            let s = Store::open(dir.path()).unwrap();
            s.server_private_key(&cfg).unwrap()
        };
        let second = {
            let s = Store::open(dir.path()).unwrap();
            s.server_private_key(&cfg).unwrap()
        };
        assert_eq!(first, second, "auto key survives store reopen");
    }

    #[test]
    fn server_key_literal_returned_verbatim() {
        let (_d, store) = store();
        let mut cfg = example_cfg();
        cfg.server.wg.private_key = crate::config::Key::Literal("LITERALKEY==".into());
        assert_eq!(store.server_private_key(&cfg).unwrap(), "LITERALKEY==");
    }

    #[test]
    fn server_key_from_file_is_trimmed() {
        let (_d, store) = store();
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), "FILEKEY==\n").unwrap();
        let mut cfg = example_cfg();
        cfg.server.wg.private_key = crate::config::Key::File(f.path().to_path_buf());
        assert_eq!(store.server_private_key(&cfg).unwrap(), "FILEKEY==");
    }

    // --- fwmark persistence -------------------------------------------------

    #[test]
    fn fwmark_roundtrip_and_missing() {
        let (_d, store) = store();
        assert_eq!(store.get_fwmark("direct").unwrap(), None);
        store.set_fwmark("direct", 0x1000_0abc).unwrap();
        assert_eq!(store.get_fwmark("direct").unwrap(), Some(0x1000_0abc));
        // Overwrite (upsert) works.
        store.set_fwmark("direct", 0x1000_0fff).unwrap();
        assert_eq!(store.get_fwmark("direct").unwrap(), Some(0x1000_0fff));
    }

    #[test]
    fn fwmark_per_slot_isolation() {
        let (_d, store) = store();
        store.set_fwmark("direct", 1).unwrap();
        store.set_fwmark("airvpn", 2).unwrap();
        assert_eq!(store.get_fwmark("direct").unwrap(), Some(1));
        assert_eq!(store.get_fwmark("airvpn").unwrap(), Some(2));
    }

    #[test]
    fn fwmark_corrupt_value_errors() {
        let (_d, store) = store();
        // Poke a non-numeric value directly into meta, then reading it must error clearly.
        store.meta_set("fwmark:direct", "not-a-number").unwrap();
        assert!(store.get_fwmark("direct").unwrap_err().to_string().contains("direct"));
    }

    // --- peer CRUD & address allocation -------------------------------------

    #[test]
    fn create_peer_allocates_sequential_addresses_after_gateway() {
        let (_d, store) = store();
        let cfg = example_cfg(); // 10.8.0.1/24 gateway
        let a = store.create_peer(&cfg, "phone").unwrap();
        let b = store.create_peer(&cfg, "laptop").unwrap();
        assert_eq!(a.address, "10.8.0.2"); // .1 is the gateway, skipped
        assert_eq!(b.address, "10.8.0.3");
        // Each peer gets a distinct keypair + PSK.
        assert_ne!(a.public_key, b.public_key);
        assert!(a.private_key.is_some());
        assert!(a.preshared_key.is_some());
        assert!(a.enabled);
    }

    #[test]
    fn create_peer_assigns_v6_aligned_to_v4_host() {
        let (_d, store) = store();
        let cfg = example_cfg(); // 10.8.0.0/24 + fd00:8::/64
        let a = store.create_peer(&cfg, "phone").unwrap();
        let b = store.create_peer(&cfg, "laptop").unwrap();
        // The v6 host mirrors the v4 host: 10.8.0.2 -> fd00:8::2, etc.
        assert_eq!(a.address, "10.8.0.2");
        assert_eq!(a.address6.as_deref(), Some("fd00:8::2"));
        assert_eq!(b.address, "10.8.0.3");
        assert_eq!(b.address6.as_deref(), Some("fd00:8::3"));
    }

    #[test]
    fn create_peer_omits_v6_when_no_range_configured() {
        let (_d, store) = store();
        let mut cfg = example_cfg();
        cfg.server.wg.address6 = None;
        let a = store.create_peer(&cfg, "phone").unwrap();
        assert_eq!(a.address6, None);
    }

    #[test]
    fn backfill_ipv6_fills_null_peers_and_is_idempotent() {
        let (_d, store) = store();
        let mut cfg = example_cfg();
        // Create peers while no v6 range exists → they get NULL address6.
        cfg.server.wg.address6 = None;
        let a = store.create_peer(&cfg, "a").unwrap();
        let b = store.create_peer(&cfg, "b").unwrap();
        assert_eq!(a.address6, None);

        // Enable v6 and backfill: each peer gets the host aligned to its v4 address.
        cfg.server.wg.address6 = Some("fd00:8::/64".into());
        assert_eq!(store.backfill_ipv6(&cfg).unwrap(), 2);
        let filled: std::collections::HashMap<_, _> = store
            .list_peers()
            .unwrap()
            .into_iter()
            .map(|p| (p.address.clone(), p.address6.clone()))
            .collect();
        assert_eq!(filled[&a.address], Some("fd00:8::2".to_string()));
        assert_eq!(filled[&b.address], Some("fd00:8::3".to_string()));
        // Re-running touches nobody (all peers already have a v6 host).
        assert_eq!(store.backfill_ipv6(&cfg).unwrap(), 0);
    }

    #[test]
    fn backfill_ipv6_is_noop_without_v6_range() {
        let (_d, store) = store();
        let mut cfg = example_cfg();
        cfg.server.wg.address6 = None;
        store.create_peer(&cfg, "a").unwrap();
        assert_eq!(store.backfill_ipv6(&cfg).unwrap(), 0);
    }

    #[test]
    fn create_peer_reuses_freed_address() {
        let (_d, store) = store();
        let cfg = example_cfg();
        let a = store.create_peer(&cfg, "a").unwrap();
        let _b = store.create_peer(&cfg, "b").unwrap();
        assert_eq!(a.address, "10.8.0.2");
        store.delete_peer(&a.public_key).unwrap();
        // The lowest free host address (.2 again) is handed out next.
        let c = store.create_peer(&cfg, "c").unwrap();
        assert_eq!(c.address, "10.8.0.2");
    }

    #[test]
    fn address_pool_exhaustion_errors() {
        let (_d, store) = store();
        let mut cfg = example_cfg();
        // A /30 has hosts .1 and .2; gateway .1 is taken, so exactly one peer fits.
        cfg.server.wg.address = "10.9.0.1/30".into();
        let _only = store.create_peer(&cfg, "only").unwrap();
        let err = store.create_peer(&cfg, "toomany").unwrap_err();
        assert!(err.to_string().contains("no free addresses"));
    }

    #[test]
    fn list_get_delete_and_enabled() {
        let (_d, store) = store();
        let cfg = example_cfg();
        let a = store.create_peer(&cfg, "a").unwrap();
        let b = store.create_peer(&cfg, "b").unwrap();

        assert_eq!(store.list_peers().unwrap().len(), 2);
        // get by public key
        let got = store.get_peer(&a.public_key).unwrap().unwrap();
        assert_eq!(got.name, "a");
        assert!(store.get_peer("nonexistent").unwrap().is_none());

        // toggle enabled
        store.set_enabled(&a.public_key, false).unwrap();
        assert!(!store.get_peer(&a.public_key).unwrap().unwrap().enabled);
        store.set_enabled(&a.public_key, true).unwrap();
        assert!(store.get_peer(&a.public_key).unwrap().unwrap().enabled);

        // rename
        assert!(store.rename_peer(&a.public_key, "laptop").unwrap());
        assert_eq!(store.get_peer(&a.public_key).unwrap().unwrap().name, "laptop");
        assert!(!store.rename_peer("nonexistent", "x").unwrap());

        // delete
        store.delete_peer(&b.public_key).unwrap();
        assert_eq!(store.list_peers().unwrap().len(), 1);
        assert!(store.get_peer(&b.public_key).unwrap().is_none());
    }

    #[test]
    fn list_peers_ordered_by_creation() {
        let (_d, store) = store();
        let cfg = example_cfg();
        // Addresses increase with creation; listing is ordered by created_at, so the
        // returned addresses are monotonically non-decreasing in allocation order.
        let mut names = Vec::new();
        for n in ["one", "two", "three"] {
            names.push(store.create_peer(&cfg, n).unwrap().address);
        }
        let listed: Vec<_> = store.list_peers().unwrap().into_iter().map(|p| p.address).collect();
        assert_eq!(listed, names);
    }

    #[test]
    fn delete_missing_peer_is_ok() {
        let (_d, store) = store();
        // Deleting a non-existent key is a no-op, not an error.
        store.delete_peer("nope").unwrap();
    }

    #[test]
    fn peers_persist_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = example_cfg();
        let pk = {
            let s = Store::open(dir.path()).unwrap();
            s.create_peer(&cfg, "persisted").unwrap().public_key
        };
        let s2 = Store::open(dir.path()).unwrap();
        assert!(s2.get_peer(&pk).unwrap().is_some());
    }
}
