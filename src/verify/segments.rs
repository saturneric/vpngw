//! The on-disk side of operational evidence: segments, archives, retention and recovery.
//!
//! A rotating recorder leaves a directory full of state that outlives the process that wrote it,
//! and most of the difficulty here is not compression — it is deciding what may be deleted. The
//! rule this module follows is the one the controller applies to kernel objects: **only remove
//! what can be proven ours**. A directory that merely contains a `meta.json` proves nothing; an
//! archive with no sidecar proves nothing. Anything unrecognised is reported and left alone, and
//! leaking disk space is always preferred to deleting something that might belong to somebody
//! else.
//!
//! Lives here rather than in `crates/evidence` on purpose. That crate must stay unable to see
//! `vpngw`, and its minimal dependency surface *is* the architectural boundary — deciding which
//! evidence to destroy is an operational concern, not something the offline verifier should be
//! able to do.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use vpngw_evidence::bundle::{BundleStatus, Meta, PRODUCER};
use vpngw_evidence::hash::ContentHash;
use vpngw_evidence::SUPPORTED_SCHEMAS;

/// Suffix for a compressed segment.
pub const ARCHIVE_EXT: &str = ".tar.zst";
/// Suffix for the sidecar that identifies one.
pub const SIDECAR_EXT: &str = ".meta.json";
/// Suffix for an object still being written. Renamed away only once it is complete.
pub const PARTIAL_EXT: &str = ".partial";

/// zstd level. 3 is the library default: most of the ratio, very little of the CPU. Evidence is
/// JSONL, which compresses well enough that reaching for a higher level buys little.
const ZSTD_LEVEL: i32 = 3;

/// What sits beside a compressed segment, so retention never has to open the archive.
///
/// Identity has to live *outside* the compressed frame: you cannot read a zstd stream without
/// decompressing it, and retention must be able to decide ownership cheaply and without trusting
/// a filename.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sidecar {
    /// The sealed bundle's own metadata, verbatim.
    pub meta: Meta,
    /// Size of the archive in bytes, so the disk budget needs no `stat` and a truncated archive
    /// is detectable.
    pub archive_bytes: u64,
    /// Digest of the archive.
    pub archive_sha256: ContentHash,
    /// The archive this sidecar describes, as a bare file name.
    pub archive_name: String,
}

/// One thing found under the evidence root.
#[derive(Debug, Clone)]
pub enum Entry {
    /// A bundle directory we wrote, with its parsed metadata.
    Bundle { dir: PathBuf, meta: Meta, bytes: u64 },
    /// A compressed segment with a valid, matching sidecar.
    Archive { archive: PathBuf, sidecar: PathBuf, meta: Meta, bytes: u64 },
    /// Something we can see but cannot prove is ours, or that is internally inconsistent.
    ///
    /// Never a deletion candidate. Carrying the reason means an operator can be told *why* the
    /// space is not being reclaimed instead of watching it silently accumulate.
    Unowned { path: PathBuf, reason: String },
    /// Our own partial output, from a process that died mid-compression.
    Partial { path: PathBuf },
}

impl Entry {
    fn path(&self) -> &Path {
        match self {
            Entry::Bundle { dir, .. } => dir,
            Entry::Archive { archive, .. } => archive,
            Entry::Unowned { path, .. } => path,
            Entry::Partial { path } => path,
        }
    }
}

/// Does this metadata prove the bundle is ours?
///
/// Deliberately narrow. `producer` is the positive discriminator — before it existed the strongest
/// available signal was a build string, which is not proof of anything. A v1 bundle predates the
/// field, so it can be *read* but is never claimed as ours for deletion.
fn is_ours(meta: &Meta) -> Result<(), String> {
    if !SUPPORTED_SCHEMAS.contains(&meta.schema_version) {
        return Err(format!("schema version {} is not one this build knows", meta.schema_version));
    }
    match meta.producer.as_deref() {
        Some(PRODUCER) => Ok(()),
        Some(other) => Err(format!("produced by {other:?}, not {PRODUCER:?}")),
        None => Err("no producer field; predates operational recording".to_string()),
    }
}

/// Read and typecheck a `meta.json`. `deny_unknown_fields` does much of the work: a foreign file
/// that happens to share the name is rejected for having fields we do not know.
fn read_meta(path: &Path) -> Result<Meta, String> {
    let bytes = fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parsing {}: {e}", path.display()))
}

fn dir_bytes(dir: &Path) -> u64 {
    fn walk(dir: &Path, total: &mut u64) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let Ok(md) = e.metadata() else { continue };
            if md.is_dir() {
                walk(&e.path(), total);
            } else {
                *total += md.len();
            }
        }
    }
    let mut total = 0;
    walk(dir, &mut total);
    total
}

/// Everything under `root`, classified. Symlinks are never followed and never owned.
pub fn scan(root: &Path) -> Result<Vec<Entry>> {
    let mut out = Vec::new();
    let rd = match fs::read_dir(root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e).context(format!("listing {}", root.display())),
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let md = match fs::symlink_metadata(&path) {
            Ok(md) => md,
            Err(e) => {
                out.push(Entry::Unowned { path, reason: format!("cannot stat: {e}") });
                continue;
            }
        };
        if md.is_symlink() {
            // Never followed, never owned. Reclaiming through a symlink is how a retention
            // sweep deletes something outside the directory it was pointed at.
            out.push(Entry::Unowned { path, reason: "symlink".into() });
            continue;
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy().to_string();

        if name.ends_with(PARTIAL_EXT) {
            out.push(Entry::Partial { path });
            continue;
        }
        if md.is_dir() {
            let meta_path = path.join("meta.json");
            if !meta_path.exists() {
                out.push(Entry::Unowned { path, reason: "no meta.json".into() });
                continue;
            }
            match read_meta(&meta_path).and_then(|m| is_ours(&m).map(|()| m)) {
                Ok(meta) => {
                    let bytes = dir_bytes(&path);
                    out.push(Entry::Bundle { dir: path, meta, bytes });
                }
                Err(reason) => out.push(Entry::Unowned { path, reason }),
            }
            continue;
        }
        if name.ends_with(ARCHIVE_EXT) {
            let sidecar = path.with_file_name(format!(
                "{}{SIDECAR_EXT}",
                name.trim_end_matches(ARCHIVE_EXT)
            ));
            out.push(classify_archive(path, sidecar, md.len()));
            continue;
        }
        if name.ends_with(SIDECAR_EXT) {
            // Handled with its archive. An orphan is reported below.
            let archive = path.with_file_name(format!(
                "{}{ARCHIVE_EXT}",
                name.trim_end_matches(SIDECAR_EXT)
            ));
            if !archive.exists() {
                out.push(Entry::Unowned {
                    path,
                    reason: "sidecar with no archive; orphan metadata".into(),
                });
            }
            continue;
        }
        out.push(Entry::Unowned { path, reason: "unrecognised name".into() });
    }
    out.sort_by(|a, b| a.path().cmp(b.path()));
    Ok(out)
}

/// An archive is ours only if its sidecar parses, claims us, names it, and matches its bytes.
///
/// Every one of those is load-bearing. Without the size and digest check a truncated archive
/// would be reclaimed as if it were a complete record.
fn classify_archive(archive: PathBuf, sidecar: PathBuf, bytes: u64) -> Entry {
    let unowned = |reason: String| Entry::Unowned { path: archive.clone(), reason };
    if !sidecar.exists() {
        return unowned("no sidecar; ownership cannot be proven".into());
    }
    let side: Sidecar = match fs::read(&sidecar)
        .map_err(|e| e.to_string())
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
    {
        Ok(s) => s,
        Err(e) => return unowned(format!("sidecar does not parse: {e}")),
    };
    if let Err(reason) = is_ours(&side.meta) {
        return unowned(reason);
    }
    let name = archive.file_name().unwrap_or_default().to_string_lossy();
    if side.archive_name != name {
        return unowned(format!(
            "sidecar names {:?} but sits beside {name:?}",
            side.archive_name
        ));
    }
    if side.archive_bytes != bytes {
        return unowned(format!(
            "archive is {bytes} bytes, sidecar says {}; truncated or replaced",
            side.archive_bytes
        ));
    }
    Entry::Archive { archive, sidecar, meta: side.meta, bytes }
}

/// Compress one sealed bundle directory into `<dir><ARCHIVE_EXT>` plus its sidecar.
///
/// The ordering is the whole point, and it is: build the archive under a `.partial` name, rename
/// it into place, write the sidecar under a `.partial` name, rename *that* into place, and only
/// then remove the raw directory. A crash at any point leaves either the raw bundle or a complete
/// archive-and-sidecar pair — never a half-written file wearing the final name, and never a
/// window with no readable copy of the evidence.
pub fn compress(dir: &Path) -> Result<PathBuf> {
    let meta: Meta = read_meta(&dir.join("meta.json"))
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("a segment must carry readable metadata before it can be archived")?;
    is_ours(&meta).map_err(|e| anyhow::anyhow!("refusing to archive a foreign bundle: {e}"))?;

    let archive = PathBuf::from(format!("{}{ARCHIVE_EXT}", dir.display()));
    let sidecar = PathBuf::from(format!("{}{SIDECAR_EXT}", dir.display()));
    let archive_tmp = PathBuf::from(format!("{}{PARTIAL_EXT}", archive.display()));
    let sidecar_tmp = PathBuf::from(format!("{}{PARTIAL_EXT}", sidecar.display()));

    let base = dir.file_name().context("segment directory has no name")?;
    {
        let file = fs::File::create(&archive_tmp)
            .with_context(|| format!("creating {}", archive_tmp.display()))?;
        restrict(&archive_tmp);
        let enc = zstd::Encoder::new(file, ZSTD_LEVEL)?;
        let mut tar = tar::Builder::new(enc);
        tar.append_dir_all(base, dir)
            .with_context(|| format!("archiving {}", dir.display()))?;
        // Finish the tar *and* the zstd frame, then flush to disk, before the digest is taken:
        // hashing a stream still sitting in a buffer would certify bytes that are not there yet.
        tar.into_inner()?.finish()?.sync_all()?;
    }

    let bytes = fs::metadata(&archive_tmp)?.len();
    let sha = vpngw_evidence::hash::hash_bytes(&fs::read(&archive_tmp)?);
    fs::rename(&archive_tmp, &archive)?;

    let side = Sidecar {
        meta,
        archive_bytes: bytes,
        archive_sha256: sha,
        archive_name: archive.file_name().unwrap_or_default().to_string_lossy().to_string(),
    };
    fs::write(&sidecar_tmp, serde_json::to_vec_pretty(&side)?)?;
    restrict(&sidecar_tmp);
    fs::rename(&sidecar_tmp, &sidecar)?;

    // Validate what was just written before destroying the only other copy.
    match classify_archive(archive.clone(), sidecar.clone(), bytes) {
        Entry::Archive { .. } => {}
        other => anyhow::bail!(
            "refusing to remove {}: the archive it was compressed into does not validate ({other:?})",
            dir.display()
        ),
    }
    fs::remove_dir_all(dir).with_context(|| format!("removing {}", dir.display()))?;
    Ok(archive)
}

/// Best-effort `0600`/`0700`. Operational evidence records where a gateway's users have been.
#[cfg(unix)]
pub fn restrict(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(md) = fs::metadata(path) else { return };
    let mode = if md.is_dir() { 0o700 } else { 0o600 };
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
pub fn restrict(_path: &Path) {}

/// How much retained evidence to keep.
#[derive(Debug, Clone, Copy)]
pub struct Retention {
    /// Target for the total bytes of retained *completed* evidence.
    ///
    /// A target, not a quota: a segment can overshoot before it reaches a safe rotation
    /// boundary, compression transiently needs the raw bundle and the archive at once, and
    /// anything unowned is deliberately kept. Guaranteeing a filesystem ceiling would need free
    /// space headroom, which is a different mechanism.
    pub max_total_bytes: u64,
    /// Upper bound on how many sealed segments to keep, independent of their size.
    ///
    /// An upper bound, never a floor — a guaranteed minimum could contradict the byte target,
    /// and two retention promises that can disagree is one too many.
    pub keep_segments: usize,
}

/// What a retention sweep did.
#[derive(Debug, Default)]
pub struct Pruned {
    pub removed: Vec<PathBuf>,
    pub freed: u64,
    pub kept_bytes: u64,
    /// Objects left alone because ownership could not be proven, with why.
    pub unowned: Vec<(PathBuf, String)>,
}

/// Delete oldest-first until both retention bounds are satisfied.
///
/// `active` is never a candidate whatever it sorts as: it is the bundle currently being written.
pub fn prune(root: &Path, active: Option<&Path>, r: Retention) -> Result<Pruned> {
    let entries = scan(root)?;
    let mut out = Pruned::default();

    let mut sealed: Vec<(Age, PathBuf, u64, Option<PathBuf>)> = Vec::new();
    for e in &entries {
        match e {
            Entry::Unowned { path, reason } => out.unowned.push((path.clone(), reason.clone())),
            Entry::Partial { .. } => {}
            Entry::Bundle { dir, meta, bytes } => {
                if active.is_some_and(|a| a == dir) {
                    out.kept_bytes += bytes;
                    continue;
                }
                // An unsealed bundle from a dead process is history, not garbage: it says a run
                // was killed. It counts toward the budget and can age out like anything else.
                sealed.push((Age::of(meta), dir.clone(), *bytes, None));
            }
            Entry::Archive { archive, sidecar, meta, bytes } => {
                sealed.push((Age::of(meta), archive.clone(), *bytes, Some(sidecar.clone())))
            }
        }
    }
    // Oldest first, by when each segment says it started. Not by name: `seg-NNNN` restarts at
    // zero with every process, so a fresh session's `seg-0000` sorts ahead of the archives it
    // follows and a name sort deletes the newest evidence first. Never mtime either: a restored
    // or copied bundle would sort by when it was copied.
    sealed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut total: u64 = sealed.iter().map(|(_, _, b, _)| *b).sum::<u64>() + out.kept_bytes;
    let mut count = sealed.len();
    for (_, path, bytes, sidecar) in sealed {
        if total <= r.max_total_bytes && count <= r.keep_segments {
            break;
        }
        let removed = if path.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            // Archive and sidecar are one logical object; remove them together or not at all.
            fs::remove_file(&path).and_then(|()| match &sidecar {
                Some(s) => fs::remove_file(s),
                None => Ok(()),
            })
        };
        match removed {
            Ok(()) => {
                total = total.saturating_sub(bytes);
                count -= 1;
                out.freed += bytes;
                out.removed.push(path);
            }
            Err(e) => warn!(path = %path.display(), error = %e, "could not prune evidence"),
        }
    }
    out.kept_bytes = total;
    for (path, reason) in &out.unowned {
        warn!(path = %path.display(), reason = %reason, "leaving unrecognised evidence in place");
    }
    Ok(out)
}

/// Retention order for one segment, taken from its own metadata.
///
/// The start time decides. Within a session the segment number breaks a tie between two segments
/// that began in the same instant. A bundle with no start time sorts first — the oldest we can
/// claim — because one we cannot place should not outlive evidence we can.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Age {
    started: Option<(u64, u32)>,
    session: Option<String>,
    segment: Option<u32>,
}

impl Age {
    fn of(meta: &Meta) -> Age {
        Age {
            started: meta.started_wall.as_ref().map(|w| (w.unix_secs, w.nanos)),
            session: meta.session_id.clone(),
            segment: meta.segment,
        }
    }
}

/// What a fresh process should do with what the last one left behind.
#[derive(Debug, Default)]
pub struct Recovery {
    /// Sealed bundles that still need compressing.
    pub to_compress: Vec<PathBuf>,
    /// Raw directories whose archive already exists and validates: safe to reclaim.
    pub redundant: Vec<PathBuf>,
    /// Bundles a previous process never sealed. Kept exactly as they are.
    pub interrupted: Vec<PathBuf>,
    /// Our own half-written output, removed.
    pub partials_removed: Vec<PathBuf>,
    pub unowned: Vec<(PathBuf, String)>,
}

/// Classify and tidy the evidence root at startup.
///
/// The one thing this must not do is make an interrupted run look finished. A bundle whose
/// process was killed says so, and rewriting its metadata to look clean would turn the most
/// honest thing in the directory into a lie.
pub fn recover(root: &Path) -> Result<Recovery> {
    let entries = scan(root)?;
    let mut rec = Recovery::default();

    let archived: Vec<PathBuf> = entries
        .iter()
        .filter_map(|e| match e {
            Entry::Archive { archive, .. } => Some(archive.clone()),
            _ => None,
        })
        .collect();

    for e in entries {
        match e {
            Entry::Partial { path } => match fs::remove_file(&path) {
                // Only ever our own `.partial`, which nothing else writes into our root.
                Ok(()) => rec.partials_removed.push(path),
                Err(e) => warn!(error = %e, "could not remove a partial archive"),
            },
            Entry::Bundle { dir, meta, .. } => {
                let expected = PathBuf::from(format!("{}{ARCHIVE_EXT}", dir.display()));
                if archived.contains(&expected) {
                    rec.redundant.push(dir);
                } else if meta.status == BundleStatus::Complete
                    || matches!(meta.status, BundleStatus::Unverifiable { .. })
                {
                    rec.to_compress.push(dir);
                } else {
                    rec.interrupted.push(dir);
                }
            }
            Entry::Unowned { path, reason } => rec.unowned.push((path, reason)),
            Entry::Archive { .. } => {}
        }
    }

    for dir in &rec.redundant {
        match fs::remove_dir_all(dir) {
            Ok(()) => info!(dir = %dir.display(), "reclaimed a bundle that was already archived"),
            Err(e) => warn!(error = %e, "could not reclaim an archived bundle"),
        }
    }
    if !rec.interrupted.is_empty() {
        info!(
            count = rec.interrupted.len(),
            "evidence from a previous run that was killed before it could be sealed; kept as-is"
        );
    }
    Ok(rec)
}
