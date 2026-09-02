//! What the platform can do, what it is currently configured to do, and what we own.
//!
//! Three questions that get confused with each other, and answering them together is how an
//! operator ends up chasing the wrong thing:
//!
//! ```text
//! Capability         can this kernel implement the primitive at all?      UNSUPPORTED
//! PrerequisiteState  it can, but is the host configured for it now?       MISCONFIGURED
//! Drift              our own state differs from the plan                  reconciled
//! ```
//!
//! Only the third is ours to fix, and the controller already does, continuously. The first two
//! are decided before the first reconcile pass and block startup — because programming half a
//! gateway on a kernel that cannot finish the job is how a partially-configured data plane comes
//! into existence, which is the one state this design exists to avoid.
//!
//! # Who owns a sysctl
//!
//! The operator, not this daemon, and deliberately. Under the supported deployment model
//! `/proc/sys` is mounted read-only in the container even with `NET_ADMIN`; the values are
//! host-wide; and the compose `sysctls:` block is their declared owner. So a wrong sysctl is a
//! *misconfiguration* — startup-blocking, operator-fixable, and reported with the exact line to
//! apply. Calling it "unsupported" would send somebody to look for a kernel option that is
//! already there, and reconciling it would mean this daemon quietly changing host-wide network
//! behaviour nobody asked it to touch.
//!
//! # Probing never writes
//!
//! Every check here reads: `nft -c` parses without applying, `/proc` and `/sys` are read, and
//! the WireGuard check asks whether the module is present rather than creating a device. A probe
//! that mutated to find out whether it could mutate would be indistinguishable from the startup
//! it is supposed to gate.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::config::Config;

/// How much a requirement matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// Nothing works without it.
    Required,
    /// Required only because of something this configuration asks for.
    Conditional,
    /// Nice to have; its absence costs a feature, not the gateway.
    Optional,
}

/// Whether the platform can do a thing at all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CapabilityStatus {
    Supported,
    Unsupported { why: String },
}

/// Whether the host is currently configured for a thing it can do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PrerequisiteStatus {
    Ok,
    Misconfigured {
        current: String,
        wanted: String,
        /// What to change, spelled out. An operator reading this in a container log should not
        /// have to work out which of the several ways to set a sysctl applies to them.
        fix: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityResult {
    pub name: String,
    pub class: Class,
    pub status: CapabilityStatus,
    /// What in the configuration made this necessary, for a `Conditional` one.
    pub required_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrerequisiteResult {
    pub name: String,
    pub class: Class,
    pub status: PrerequisiteStatus,
    pub required_by: Option<String>,
}

/// Everything the platform check found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub capabilities: Vec<CapabilityResult>,
    pub prerequisites: Vec<PrerequisiteResult>,
}

/// Why startup must not proceed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// The platform cannot do something this configuration needs.
    Unsupported(String),
    /// It can, and the host is not set up for it.
    Misconfigured(String),
}

impl Block {
    /// Exit code: 4 for a platform that cannot, 5 for a host that is not set up.
    ///
    /// Different numbers because they have different owners and different fixes — one means
    /// "use a different kernel or deployment", the other means "change this line".
    pub fn exit_code(&self) -> u8 {
        match self {
            Block::Unsupported(_) => 4,
            Block::Misconfigured(_) => 5,
        }
    }
}

impl Report {
    /// The first reason startup must not proceed, if there is one.
    ///
    /// Unsupported before misconfigured: there is no point telling somebody to set a sysctl for
    /// a feature their kernel does not have.
    pub fn blocking(&self) -> Option<Block> {
        for c in &self.capabilities {
            if c.class == Class::Optional {
                continue;
            }
            if let CapabilityStatus::Unsupported { why } = &c.status {
                return Some(Block::Unsupported(format!("{}: {why}", c.name)));
            }
        }
        for p in &self.prerequisites {
            if p.class == Class::Optional {
                continue;
            }
            if let PrerequisiteStatus::Misconfigured { current, wanted, fix } = &p.status {
                return Some(Block::Misconfigured(format!(
                    "{} is {current}, needs {wanted} — {fix}",
                    p.name
                )));
            }
        }
        None
    }

    /// The three-section table, for `--doctor` and for a startup refusal.
    pub fn human(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "UNSUPPORTED (this platform cannot):");
        let mut any = false;
        for c in &self.capabilities {
            if let CapabilityStatus::Unsupported { why } = &c.status {
                any = true;
                let _ = writeln!(s, "  {:<32} {why}", c.name);
            }
        }
        if !any {
            let _ = writeln!(s, "  (nothing)");
        }

        let _ = writeln!(s, "\nSUPPORTED BUT MISCONFIGURED (this host is not set up for it):");
        any = false;
        for p in &self.prerequisites {
            if let PrerequisiteStatus::Misconfigured { current, wanted, fix } = &p.status {
                any = true;
                let _ = writeln!(s, "  {:<32} is {current}, needs {wanted}", p.name);
                let _ = writeln!(s, "  {:<32}   {fix}", "");
            }
        }
        if !any {
            let _ = writeln!(s, "  (nothing)");
        }

        let _ = writeln!(s, "\nOK:");
        for c in &self.capabilities {
            if c.status == CapabilityStatus::Supported {
                let _ = writeln!(s, "  {:<32} supported", c.name);
            }
        }
        for p in &self.prerequisites {
            if p.status == PrerequisiteStatus::Ok {
                let _ = writeln!(s, "  {:<32} configured", p.name);
            }
        }
        let _ = writeln!(
            s,
            "\nDrift in state this daemon owns — a missing rule, a route, a peer — is not \
             reported here.\nIt is repaired continuously; ask /api/controller what it currently \
             sees."
        );
        s
    }
}

/// The raw facts a probe gathers, separated from what they mean.
///
/// Split so the classification is testable without a kernel: deciding that a wrong `ip_forward`
/// is a misconfiguration rather than an unsupported platform is the part that has to be right,
/// and it should not need root to check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub cap_net_admin: bool,
    pub netlink: bool,
    /// Whether `nft` accepted the ruleset this configuration renders. `None` when `nft` could
    /// not be run at all, which is a different answer from "it rejected it".
    pub nft_accepts_ruleset: Option<Result<(), String>>,
    pub wireguard_module: bool,
    pub conntrack: bool,
    /// `net.ipv4.ip_forward`, and the v6 and rp_filter values, as read.
    pub ip_forward: Option<String>,
    pub ipv6_forwarding: Option<String>,
    pub rp_filter_all: Option<String>,
    pub rp_filter_default: Option<String>,
}

/// What a configuration needs beyond the baseline.
fn needs_ipv6(cfg: &Config) -> Option<String> {
    cfg.server
        .wg
        .address6
        .as_ref()
        .map(|a| format!("config: server.wg.address6 = {a}"))
}

/// Turn facts into a verdict.
///
/// Pure, and deliberately: this is where the distinction the whole module exists for is drawn,
/// and it must be checkable without the platform that would make it true.
pub fn classify(cfg: &Config, facts: &Facts) -> Report {
    let mut capabilities = Vec::new();
    let mut prerequisites = Vec::new();

    capabilities.push(CapabilityResult {
        name: "cap_net_admin".into(),
        class: Class::Required,
        status: if facts.cap_net_admin {
            CapabilityStatus::Supported
        } else {
            CapabilityStatus::Unsupported {
                why: "this process does not hold CAP_NET_ADMIN, so it cannot program the kernel"
                    .into(),
            }
        },
        required_by: None,
    });
    capabilities.push(CapabilityResult {
        name: "netlink".into(),
        class: Class::Required,
        status: if facts.netlink {
            CapabilityStatus::Supported
        } else {
            CapabilityStatus::Unsupported {
                why: "a route netlink socket could not be opened".into(),
            }
        },
        required_by: None,
    });
    capabilities.push(CapabilityResult {
        name: "nftables".into(),
        class: Class::Required,
        status: match &facts.nft_accepts_ruleset {
            Some(Ok(())) => CapabilityStatus::Supported,
            Some(Err(e)) => CapabilityStatus::Unsupported {
                why: format!("nft rejected the ruleset this configuration renders: {e}"),
            },
            None => CapabilityStatus::Unsupported {
                why: "`nft` could not be run".into(),
            },
        },
        required_by: None,
    });
    capabilities.push(CapabilityResult {
        name: "wireguard".into(),
        class: Class::Required,
        status: if facts.wireguard_module {
            CapabilityStatus::Supported
        } else {
            CapabilityStatus::Unsupported {
                why: "this kernel has no WireGuard support (module not loaded and not built in)"
                    .into(),
            }
        },
        required_by: None,
    });
    capabilities.push(CapabilityResult {
        name: "conntrack".into(),
        // Only the kill-switch design needs marks to survive on a connection.
        class: if cfg.killswitch_armed() { Class::Required } else { Class::Optional },
        status: if facts.conntrack {
            CapabilityStatus::Supported
        } else {
            CapabilityStatus::Unsupported {
                why: "connection tracking is unavailable, so an established flow cannot keep \
                      the egress it started on"
                    .into(),
            }
        },
        required_by: cfg
            .killswitch_armed()
            .then(|| "config: routing.default is a tunnel, so the kill-switch is armed".into()),
    });

    prerequisites.push(sysctl(
        "net.ipv4.ip_forward",
        Class::Required,
        facts.ip_forward.as_deref(),
        |v| v == "1",
        "1",
        None,
    ));
    if let Some(why) = needs_ipv6(cfg) {
        prerequisites.push(sysctl(
            "net.ipv6.conf.all.forwarding",
            Class::Conditional,
            facts.ipv6_forwarding.as_deref(),
            |v| v == "1",
            "1",
            Some(why),
        ));
    }
    // Loose or off, never strict: the split routing is deliberately asymmetric, so a packet's
    // reply path is not the path it left by.
    for (name, value) in [
        ("net.ipv4.conf.all.rp_filter", facts.rp_filter_all.as_deref()),
        ("net.ipv4.conf.default.rp_filter", facts.rp_filter_default.as_deref()),
    ] {
        prerequisites.push(sysctl(
            name,
            Class::Required,
            value,
            |v| v == "0" || v == "2",
            "0 (off) or 2 (loose)",
            None,
        ));
    }

    Report { capabilities, prerequisites }
}

fn sysctl(
    name: &str,
    class: Class,
    value: Option<&str>,
    ok: impl Fn(&str) -> bool,
    wanted: &str,
    required_by: Option<String>,
) -> PrerequisiteResult {
    let status = match value {
        Some(v) if ok(v.trim()) => PrerequisiteStatus::Ok,
        Some(v) => PrerequisiteStatus::Misconfigured {
            current: v.trim().to_string(),
            wanted: wanted.to_string(),
            fix: fix_for(name, wanted),
        },
        None => PrerequisiteStatus::Misconfigured {
            current: "unreadable".into(),
            wanted: wanted.to_string(),
            fix: fix_for(name, wanted),
        },
    };
    PrerequisiteResult { name: name.to_string(), class, status, required_by }
}

/// How to change a sysctl, in the form this deployment actually uses.
///
/// `/proc/sys` is read-only in the container even with `NET_ADMIN`, so `sysctl -w` inside it
/// does not work and saying so would send somebody in a circle. The compose block is the real
/// answer; the host command is the fallback for a bare-metal run.
fn fix_for(name: &str, wanted: &str) -> String {
    format!(
        "set it in the compose `sysctls:` block as `{name}: \"{}\"` (it is namespaced, so it \
         affects only this container), or `sysctl -w {name}={}` on a bare-metal host",
        first_word(wanted),
        first_word(wanted)
    )
}

fn first_word(s: &str) -> &str {
    s.split_whitespace().next().unwrap_or(s)
}

// --- gathering the facts -------------------------------------------------------

/// Ask the machine, and decide what the answers mean.
pub fn probe(cfg: &Config) -> Report {
    classify(cfg, &gather(cfg))
}

/// Read every fact. Nothing here writes.
pub fn gather(cfg: &Config) -> Facts {
    Facts {
        cap_net_admin: has_cap_net_admin(),
        netlink: crate::netlink::connect().is_ok(),
        nft_accepts_ruleset: nft_accepts(cfg),
        wireguard_module: wireguard_present(),
        // Either is enough: the sysctl tree exists when the subsystem is present, and the
        // table exists when it has been used. Neither is created by looking.
        conntrack: std::path::Path::new("/proc/sys/net/netfilter").exists()
            || std::path::Path::new("/proc/net/nf_conntrack").exists(),
        ip_forward: read_sysctl("net/ipv4/ip_forward"),
        ipv6_forwarding: read_sysctl("net/ipv6/conf/all/forwarding"),
        rp_filter_all: read_sysctl("net/ipv4/conf/all/rp_filter"),
        rp_filter_default: read_sysctl("net/ipv4/conf/default/rp_filter"),
    }
}

fn read_sysctl(path: &str) -> Option<String> {
    std::fs::read_to_string(format!("/proc/sys/{path}")).ok()
}

/// Whether this process holds `CAP_NET_ADMIN` in its effective set.
///
/// Read from `/proc/self/status` rather than attempted: a probe that found out by trying to
/// program the kernel would be doing the thing it is supposed to be gating.
fn has_cap_net_admin() -> bool {
    const CAP_NET_ADMIN: u32 = 12;
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else { return false };
    status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .is_some_and(|caps| caps & (1 << CAP_NET_ADMIN) != 0)
}

/// Whether this kernel has WireGuard, without creating a device to find out.
fn wireguard_present() -> bool {
    if std::path::Path::new("/sys/module/wireguard").exists() {
        return true;
    }
    // Built in rather than loaded: there is no `/sys/module` entry, and the module list the
    // kernel was built with is the record.
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    std::fs::read_to_string(format!("/lib/modules/{}/modules.builtin", release.trim()))
        .is_ok_and(|s| s.contains("wireguard"))
}

/// Whether `nft` will accept the ruleset this configuration renders.
///
/// The real ruleset, checked by the real parser. Asking whether the binary exists would say
/// nothing about whether this nftables understands the expressions the renderer emits, and
/// those are the version-sensitive part — a kernel that cannot parse them fails at apply time,
/// which is after the point of no return.
///
/// `-c` checks without applying. `None` means `nft` could not be run at all, which is a
/// different answer from a rejection and is reported as one.
fn nft_accepts(cfg: &Config) -> Option<Result<(), String>> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let uplink = crate::net::routing::uplink(cfg).unwrap_or_else(|_| "eth0".to_string());
    let plan = crate::net::plan::PolicyPlan::from_config(
        cfg,
        &uplink,
        &crate::net::marks::Marks::preview(cfg),
        &crate::net::tables::Tables::preview(cfg),
        "PREVIEW",
        &[],
        0,
    )
    .ok()?;
    let json = crate::net::firewall::ruleset(&plan.firewall);

    let mut child = Command::new("nft")
        .args(["-c", "-j", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    child.stdin.as_mut()?.write_all(json.as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    if out.status.success() {
        return Some(Ok(()));
    }
    Some(Err(String::from_utf8_lossy(&out.stderr).trim().to_string()))
}
