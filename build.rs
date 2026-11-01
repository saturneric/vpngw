//! Build the React web UI (in `web/`) so its `dist/` output can be embedded into
//! the binary via `rust-embed` (see `src/api/mod.rs`).
//!
//! Behaviour:
//!   * If `npm` is available, run `npm ci` (first build) / `npm install` then
//!     `npm run build` to produce `web/dist`.
//!   * If `npm` is missing or `VPNGW_SKIP_WEB_BUILD=1`, skip the build but still
//!     guarantee a `web/dist/index.html` placeholder exists so the embed compiles.
//!
//! The Docker build stage installs Node so production images get the real UI.

use std::path::Path;
use std::process::Command;

fn main() {
    emit_git_sha();

    let web = Path::new("web");
    let dist = web.join("dist");

    // Rebuild the crate when the frontend sources change.
    for p in ["web/src", "web/index.html", "web/package.json", "web/vite.config.ts"] {
        println!("cargo:rerun-if-changed={p}");
    }
    println!("cargo:rerun-if-env-changed=VPNGW_SKIP_WEB_BUILD");

    let skip = std::env::var("VPNGW_SKIP_WEB_BUILD").is_ok();
    let have_npm = !skip && web.join("package.json").exists() && which_npm();

    if have_npm {
        if !web.join("node_modules").exists() {
            run(web, npm(), &[install_subcmd(web)]);
        }
        run(web, npm(), &["run", "build"]);
    }

    // Guarantee the embed target exists even without a frontend build.
    if !dist.join("index.html").exists() {
        std::fs::create_dir_all(&dist).ok();
        std::fs::write(
            dist.join("index.html"),
            "<!doctype html><meta charset=utf-8><title>vpngw</title>\
             <body style=\"font:15px system-ui;padding:2rem\">\
             <h1>vpngw</h1><p>Web UI was not built. Run <code>npm --prefix web ci && \
             npm --prefix web run build</code> and rebuild, or build with Node available.</p>",
        )
        .expect("write placeholder index.html");
        if !have_npm && !skip {
            println!("cargo:warning=npm not found; embedded a placeholder web UI. Install Node to build the real UI.");
        }
    }
}

/// Embed the git commit as `VPNGW_GIT_SHA` (read via `env!` in `src/lib.rs`).
///
/// Resolution order:
///   1. An explicit `VPNGW_GIT_SHA` env var — the Docker build passes this as a
///      `--build-arg` because `.dockerignore` excludes `.git` from the build context.
///   2. `git rev-parse --short HEAD` (+ `-dirty` if the worktree has changes) — native
///      builds where the repo is present.
///   3. `"unknown"` — no git, no override.
fn emit_git_sha() {
    // Rebuild when the checked-out commit moves. Only when there is a `.git` to watch: cargo
    // treats a missing rerun-if-changed path as always changed, so a tree without one (the
    // Docker context, a `scripts/remote.sh` mirror) recompiled the crate on every build.
    if Path::new(".git/HEAD").exists() {
        println!("cargo:rerun-if-changed=.git/HEAD");
    }
    println!("cargo:rerun-if-env-changed=VPNGW_GIT_SHA");

    if let Ok(sha) = std::env::var("VPNGW_GIT_SHA") {
        if !sha.trim().is_empty() {
            println!("cargo:rustc-env=VPNGW_GIT_SHA={}", sha.trim());
            return;
        }
    }

    let sha = git(&["rev-parse", "--short", "HEAD"]);
    let value = match sha {
        Some(sha) => {
            let dirty = git(&["status", "--porcelain"])
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if dirty {
                format!("{sha}-dirty")
            } else {
                sha
            }
        }
        None => "unknown".to_string(),
    };
    println!("cargo:rustc-env=VPNGW_GIT_SHA={value}");
}

/// Run `git <args>` and return trimmed stdout on success, else `None`.
fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn npm() -> &'static str {
    if cfg!(windows) {
        "npm.cmd"
    } else {
        "npm"
    }
}

// Prefer reproducible `npm ci` when a lockfile is present, else `npm install`.
fn install_subcmd(web: &Path) -> &'static str {
    if web.join("package-lock.json").exists() {
        "ci"
    } else {
        "install"
    }
}

fn which_npm() -> bool {
    Command::new(npm())
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run(dir: &Path, cmd: &str, args: &[&str]) {
    let status = Command::new(cmd)
        .args(args)
        .current_dir(dir)
        .status()
        .unwrap_or_else(|e| panic!("failed to run `{cmd} {}`: {e}", args.join(" ")));
    if !status.success() {
        panic!("`{cmd} {}` failed with {status}", args.join(" "));
    }
}
