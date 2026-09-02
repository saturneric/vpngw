//! Reading and changing the configuration through the API.
//!
//! `config.yaml` has always been the daemon's read-only input: peers live in the store and
//! everything else was settled at startup. Editing it here changes that, and three properties of
//! the existing design decide the shape of what follows.
//!
//! # Secrets cannot make the round trip on their own
//!
//! `Key` and `Secret` serialize as `"<redacted>"` so no response can leak key material — and
//! `Key`'s deserializer reads that same sentinel back as a *literal key*. A document that has
//! been out to a browser and returned therefore carries the six-character string `<redacted>`
//! where the server's private key used to be, and saving it verbatim would take the gateway down
//! at the next handshake. [`Config::restore_secrets`] is what stands between those two facts;
//! nothing here writes a configuration that has not been through it.
//!
//! # The controller converges the kernel, not the process
//!
//! Routing, upstreams, the firewall and the client device are desired state: hand the controller
//! a new plan and it reconciles onto it. A listening socket is not. So a change is classified
//! before it is applied, and anything the running process cannot adopt is reported as needing a
//! restart rather than quietly reported as done.
//!
//! # A configuration that cannot compile is never written
//!
//! Validation, secret restoration and the plan build all happen first. Only once there is a plan
//! the controller could actually converge on does the file change — because the next start reads
//! that file, and a daemon that refuses to boot is a worse outcome than a change that was
//! rejected.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::config::Config;
use crate::state::Store;

/// How long to wait for the controller to reach the new generation before answering.
///
/// Long enough for an ordinary pass — which re-renders the firewall and may redial an upstream —
/// and short enough that a browser request does not hang. Exceeding it is reported, not treated
/// as failure: the controller keeps converging either way.
const CONVERGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The configuration as an operator sees it.
#[derive(Debug, Serialize)]
pub struct View {
    /// The file the daemon was started from, inside the daemon's own filesystem — under Docker
    /// that is not a path on the host.
    pub path: String,
    /// Whether this process could write it. Under the shipped compose file the mount is
    /// read-only, so editing is off until an operator removes `:ro` and restarts.
    pub writable: bool,
    /// Why not, when it is not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readonly_reason: Option<String>,
    /// The current configuration, with every secret rendered as `<redacted>`.
    ///
    /// Send it back with the sentinel left in place and the existing secret is kept; replace it
    /// and the replacement is used.
    pub yaml: String,
    /// The generation currently in force.
    pub generation: u64,
}

/// What applying a change would do, or did.
#[derive(Debug, Serialize)]
pub struct Outcome {
    pub ok: bool,
    /// Whether anything was written. False for a dry run, and for a rejected change.
    pub applied: bool,
    /// Fields the running process cannot adopt; written to disk, effective at the next start.
    pub restart_required: Vec<&'static str>,
    /// The generation the controller was asked to converge on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// Whether it got there before the deadline.
    ///
    /// `None` when there was nothing to converge: no controller, or a change the kernel plan is
    /// indifferent to — resolver steering, which takes effect on the next query.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub converged: Option<bool>,
    /// A human-readable account of what happened.
    pub detail: String,
}

#[derive(Debug, Deserialize)]
pub struct Submission {
    pub yaml: String,
}

/// Can this process write the configuration file?
///
/// Answered by asking the filesystem rather than by inspecting permissions: under Docker the
/// mount is read-only, which no mode bit on the file reveals.
pub fn writable(path: &Path) -> std::result::Result<(), String> {
    if !path.exists() {
        return Err(format!("{} does not exist", path.display()));
    }
    match std::fs::OpenOptions::new().append(true).open(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(format!(
            "{} is not writable by this process — under the shipped compose file it is mounted \
             read-only; remove `:ro` from the config bind mount and restart to enable editing",
            path.display()
        )),
        Err(e) if e.raw_os_error() == Some(30) => Err(format!(
            "{} is on a read-only filesystem — remove `:ro` from the config bind mount and \
             restart to enable editing",
            path.display()
        )),
        Err(e) => Err(format!("{} cannot be opened for writing: {e}", path.display())),
    }
}

/// The current configuration, redacted.
pub fn view(path: &Path, current: &Config, generation: u64) -> Result<View> {
    let readonly_reason = writable(path).err();
    Ok(View {
        path: path.display().to_string(),
        writable: readonly_reason.is_none(),
        readonly_reason,
        // Serialized from the parsed value rather than read off disk: reading the file would
        // hand back every secret it contains, and this endpoint is subject to the same rule as
        // every other read — no response carries key material.
        yaml: serde_yaml::to_string(current).context("serializing the configuration")?,
        generation,
    })
}

/// Turn a submission into the document that will be written, and the value it parses to.
///
/// Both come from the same text, which is the point: what is validated is exactly what is
/// persisted. Secrets are merged in first — at the document level, because a `Config` cannot
/// serialize its own — and only then is the result parsed and validated. Validating first would
/// pass a configuration whose keys are the redaction sentinel, since `validate` has no opinion
/// about key *content*.
pub fn prepare(yaml: &str, current_doc: &str) -> Result<(String, Config)> {
    let merged = crate::config::merge_secrets(yaml, current_doc)?;
    let cfg: Config = serde_yaml::from_str(&merged)
        .context("this is not a valid configuration document")?;
    cfg.validate()?;
    Ok((merged, cfg))
}

/// Build the plan the controller would be asked to converge on.
///
/// Uses `resolve` rather than `from_store`, unlike the rule-set refresh: an operator may have
/// *added* an upstream, and `from_store` fails outright for one with no persisted mark or table.
/// `resolve` keeps every existing allocation and only fills the gaps, so nothing live is
/// renumbered by adding a neighbour.
pub async fn build_plan(
    cfg: &Config,
    generation: u64,
    store: &Arc<tokio::sync::Mutex<Store>>,
) -> Result<crate::net::plan::PolicyPlan> {
    let uplink = crate::net::routing::uplink(cfg)?;

    // Ask the kernel which marks and table ids are taken *before* taking the store, because the
    // store is not `Sync` — it holds a rusqlite connection — and a guard on it cannot be held
    // across an await in a future that has to be `Send`, which every request handler's is.
    let handle = crate::netlink::connect()?;
    let used_marks = crate::netlink::used_fwmarks(&handle).await?;
    let used_tables = crate::netlink::used_tables(&handle).await?;

    let store = store.lock().await;
    let marks = crate::net::marks::Marks::allocate(cfg, &store, used_marks)?;
    let tables = crate::net::tables::Tables::allocate(cfg, &store, used_tables)?;
    let key = store.server_private_key(cfg)?;
    let peers = store.list_peers()?;
    crate::net::plan::PolicyPlan::from_config(
        cfg, &uplink, &marks, &tables, &key, &peers, generation,
    )
}

/// Write the file, keeping the previous contents beside it.
///
/// Written to a temporary file in the same directory and renamed, so a crash midway leaves the
/// old configuration intact rather than a half-written one the next start would refuse. The
/// `.bak` is what an operator reaches for when a change was accepted, converged, and turned out
/// to be a bad idea — this path deliberately has no automatic revert, because rolling the file
/// back would not roll the kernel back and the controller would simply converge on it again.
pub fn write(path: &Path, yaml: &str) -> Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    if let Ok(previous) = std::fs::read(path) {
        let backup = path.with_extension("yaml.bak");
        if let Err(e) = std::fs::write(&backup, &previous) {
            warn!(path = %backup.display(), error = %e, "could not keep a backup of the configuration");
        }
    }
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy()
    ));
    std::fs::write(&tmp, yaml.as_bytes())
        .with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

/// Everything `apply` needs, so the handler stays a handler.
pub struct ApplyCtx<'a> {
    pub path: &'a Path,
    pub base: &'a crate::config::ConfigHandle,
    pub rules: &'a crate::net::effective::RulesHandle,
    pub store: &'a Arc<tokio::sync::Mutex<Store>>,
    pub ctrl: Option<&'a crate::controller::Handle>,
    /// False for a dry run: everything is checked, nothing is written.
    pub commit: bool,
}

/// Check a submission and, if `commit`, put it into force.
pub async fn apply(ctx: ApplyCtx<'_>, yaml: &str) -> Result<Outcome> {
    let current = ctx.base.current();
    // The document on disk, not a re-serialization of the parsed value: it is the only thing
    // that still holds the real key material, since `Key` and `Secret` redact themselves.
    let current_doc = std::fs::read_to_string(ctx.path)
        .with_context(|| format!("reading {}", ctx.path.display()))?;
    let (document, next) = prepare(yaml, &current_doc)?;
    let restart_required = current.restart_required(&next);

    // Refuse early when the file cannot be written. Converging the kernel onto a configuration
    // that will vanish at the next start is the worst of both outcomes: the running gateway and
    // its own configuration file would disagree, silently, until someone restarted it.
    if ctx.commit {
        if let Err(reason) = writable(ctx.path) {
            anyhow::bail!("{reason}");
        }
    }

    // Merge rule-sets on a blocking thread: fetch and decode are synchronous, and on a cold
    // cache behind a throttling CDN this is minutes rather than milliseconds.
    let to_merge = next.clone();
    let (merged, provenance) = tokio::task::spawn_blocking(move || {
        let mut c = to_merge;
        let prov = crate::ruleset::resolve_into_tracked(&mut c);
        (c, prov)
    })
    .await
    .context("merging rule-sets")?;
    let merged = Arc::new(merged);
    let provenance = Arc::new(provenance);

    // Build the plan before writing anything. A configuration that parses and validates can
    // still fail to compile — an upstream whose interface name collides, a range with no room
    // for the gateway address — and the next start would read that file and refuse to boot.
    // What is in force now, so an unchanged desired state can be recognised rather than waited
    // on. The published snapshot is the one the controller is converging against.
    let previous_plan = ctx.rules.current().plan.clone();
    let mut plan = None;
    let mut generation = None;
    if let Some(ctrl) = ctx.ctrl {
        let target = ctrl.status().desired_generation + 1;
        let built = build_plan(&merged, target, ctx.store).await.context(
            "this configuration is valid but does not compile into a plan the controller could \
             converge on; nothing has been changed",
        )?;
        plan = Some(built);
        generation = Some(target);
    }

    if !ctx.commit {
        return Ok(Outcome {
            ok: true,
            applied: false,
            restart_required,
            generation,
            converged: None,
            detail: "the configuration is valid and compiles; nothing was written".into(),
        });
    }

    write(ctx.path, &document)?;
    info!(path = %ctx.path.display(), "configuration updated");

    // Published together, and only now: until this line every reader still sees the previous
    // configuration whole.
    ctx.base.publish(Arc::new(next));
    ctx.rules.publish(crate::net::effective::EffectiveRules {
        generation: generation.unwrap_or(0),
        config: merged.clone(),
        plan: plan.clone().map(Arc::new),
        routes: Arc::new(crate::dns::build_routes(&merged)),
        provenance,
    });

    let mut converged = None;
    let mut kernel_unchanged = false;
    if let (Some(ctrl), Some(plan), Some(target)) = (ctx.ctrl, plan, generation) {
        // Not every configuration change is a *kernel* change. Domains, keywords and regexes
        // steer at the resolver: they rebuild the DNS table and never appear in the plan, so the
        // controller sees an identical desired state and — correctly — does nothing. Waiting for
        // a generation it will never adopt would report a ten-second timeout for a change that
        // took effect immediately.
        kernel_unchanged = previous_plan
            .as_ref()
            .is_some_and(|old| old.fingerprint() == plan.fingerprint());
        ctrl.notify(crate::controller::Event::PlanChanged(Box::new(plan)));
        if !kernel_unchanged {
            converged = Some(ctrl.wait_converged(target, CONVERGE_TIMEOUT).await);
        }
    }

    let detail = match (converged, restart_required.is_empty()) {
        _ if kernel_unchanged => {
            "applied; it changes resolver steering only, so the kernel needed no reconciliation"
                .to_string()
        }
        (Some(true), true) => "applied; the gateway has converged on it".to_string(),
        (Some(true), false) => {
            "applied and converged, except for the fields listed, which take effect at the next \
             start"
                .to_string()
        }
        (Some(false), _) => format!(
            "written and handed to the controller, but it had not converged within {}s — it is \
             still trying; check the System tab",
            CONVERGE_TIMEOUT.as_secs()
        ),
        (None, _) => {
            "written; no kernel planes are running, so it takes effect at the next start"
                .to_string()
        }
    };

    Ok(Outcome {
        ok: true,
        applied: true,
        restart_required,
        generation,
        converged,
        detail,
    })
}

/// Where the backup of the previous configuration lives.
pub fn backup_path(path: &Path) -> PathBuf {
    path.with_extension("yaml.bak")
}
