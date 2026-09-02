//! `vpngw-test` — the verification harness and the offline evidence verifier.
//!
//! Separate from the daemon binary so a production build carries no scenario or topology code,
//! and so verification can run somewhere the gateway never does: `verify` needs a saved bundle
//! and nothing else — no kernel, no network, no running `vpngw`. That is the point of the whole
//! design. A verdict that required the system under test to still be up would be a verdict
//! about a moment nobody can revisit.

use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use vpngw_evidence::bundle::BundleLayout;
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::reader::LoadedRun;
use vpngw::verify::harness::deployment;
use vpngw::verify::harness::faults::Fault;
use vpngw::verify::harness::runner;
use vpngw_evidence::report::Requirements;

#[derive(Parser)]
#[command(name = "vpngw-test", about = "Verification harness and evidence verifier for vpngw")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Verify a saved evidence bundle offline and write its verdict.
    ///
    /// Exit codes: 0 pass, 1 fail, 2 unusable evidence, 3 undecided.
    Verify {
        /// The bundle directory.
        bundle: PathBuf,
        /// Treat an undecided run as a failure. For CI, where "we could not tell" should not
        /// be quietly filed alongside "we checked and it was fine".
        #[arg(long)]
        strict: bool,
        /// Require the evidence to come from a real kernel.
        ///
        /// A pass from a fake kernel proves the controller reasoned correctly; it proves
        /// nothing about any packet, and a gate that conflated the two would be measuring the
        /// wrong thing.
        #[arg(long)]
        require_real: bool,
        /// Require at least one packet to have been judged.
        ///
        /// Stronger than `--require-real`: a real-kernel run that only reconciled a control
        /// plane still says nothing about where traffic went.
        #[arg(long)]
        require_data_plane: bool,
        /// Require the run to have proved it converged.
        ///
        /// For operators asking the operational question. A verified `Pass` means every
        /// invariant held — including in a run that failed safely and never got where it was
        /// going — so wanting the exit code to answer "and did it work?" has to be asked for.
        #[arg(long)]
        require_converged: bool,
        /// Print the machine-readable verdict instead of the human summary.
        #[arg(long)]
        json: bool,
    },
    /// Print a bundle's summary without re-verifying it.
    Summarize {
        bundle: PathBuf,
    },
    /// Run the data-plane scenario against real namespaces and record an evidence bundle.
    ///
    /// Needs root, `ip` and `nft`. Builds the topology, injects traffic, watches where it goes,
    /// and tears everything down again.
    Dataplane {
        /// Where to write the bundle. Must not already contain a run.
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "config.example.yaml")]
        config: PathBuf,
        #[arg(long, default_value = "e1-dataplane")]
        scenario: String,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Break the gateway on purpose, to prove an invariant fires.
        #[arg(long)]
        fault: Option<String>,
        /// Apply the fault without recording it, to prove an unexplained change is still caught.
        #[arg(long)]
        undeclared: bool,
    },
    /// Run the full deployment: the real controller, creating real WireGuard devices.
    ///
    /// Needs root, `ip`, `nft` and the WireGuard module. The gateway namespace starts with no
    /// `wg0` and no upstream tunnel; the controller builds both. This is how an E2 bundle is
    /// produced by hand — for a frozen fixture, or to inspect a run a test only summarised.
    Deploy {
        /// Where to write the bundle. Must not already contain a run.
        #[arg(long)]
        out: PathBuf,
        /// Break something once the gateway has converged, and require it to be repaired:
        /// `device`, `upstream`, `peer` or `endpoint`.
        #[arg(long)]
        damage: Option<String>,
        /// Tear the data plane down at the end, so the ordering can be observed.
        #[arg(long)]
        teardown: bool,
        #[arg(long, default_value = "config.example.yaml")]
        config: PathBuf,
        #[arg(long, default_value = "e2-deployment")]
        scenario: String,
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    /// Receive tagged probes and report each on stdout as one JSON line.
    ///
    /// Run inside a namespace by the harness; not meant to be invoked by hand.
    Listen {
        #[arg(long)]
        port: u16,
    },
    /// Send one tagged probe.
    Send {
        /// `ip:port`.
        #[arg(long)]
        to: String,
        /// The flow id this probe belongs to.
        #[arg(long)]
        payload: String,
        /// Source port, so a continuation can reuse a flow's five-tuple.
        #[arg(long)]
        sport: Option<u16>,
    },
}

/// How a probe carries its identity.
///
/// The tag is what ties an observation to a flow. The destination travels with it because a
/// socket bound to `0.0.0.0` under an AnyIP route is told who sent a datagram but not what it
/// was addressed to — so this field is the *sender's* statement, kept for diagnosis. The
/// load-bearing part of an observation is which listener received it, and that is decided by
/// which namespace the packet reached, not by anything in the payload.
fn probe_payload(tag: &str, dst: &str, dport: u16) -> String {
    format!("vpngw-probe {tag} {dst} {dport}")
}

fn parse_probe(line: &str) -> Option<(String, String, u16)> {
    let mut parts = line.trim().split(' ');
    if parts.next()? != "vpngw-probe" {
        return None;
    }
    let tag = parts.next()?.to_string();
    let dst = parts.next()?.to_string();
    let dport = parts.next()?.parse().ok()?;
    Some((tag, dst, dport))
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Verify {
            bundle,
            strict,
            require_real,
            require_data_plane,
            require_converged,
            json,
        } => {
            let report = verify_bundle(&bundle);

            // The verdict lands next to the evidence it was drawn from, so a CI artifact
            // carries its own conclusion.
            if report.invalid_reason.is_none() {
                let path = BundleLayout::new(&bundle).verdict();
                match serde_json::to_vec_pretty(&report) {
                    Ok(bytes) => {
                        if let Err(e) = std::fs::write(&path, bytes) {
                            eprintln!("warning: could not write {}: {e}", path.display());
                        }
                    }
                    Err(e) => eprintln!("warning: could not render the verdict: {e}"),
                }
            }

            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => eprintln!("could not render the verdict: {e}"),
                }
            } else {
                print!("{}", report.human());
            }

            let req = Requirements {
                real_kernel: require_real,
                data_plane: require_data_plane,
                strict,
                converged: require_converged,
            };
            for line in report.unmet(&req) {
                eprintln!("\n{line}");
            }
            ExitCode::from(report.gated(&req).exit_code())
        }

        Command::Dataplane { out, config, scenario, seed, fault, undeclared } => {
            let fault = match fault.as_deref().map(Fault::parse) {
                Some(Some(f)) => Some(f),
                Some(None) => {
                    eprintln!("unknown fault");
                    return ExitCode::from(2);
                }
                None => None,
            };
            let exe = match std::env::current_exe() {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("cannot find this binary: {e}");
                    return ExitCode::from(2);
                }
            };
            match runner::dataplane(runner::Options {
                out,
                config,
                scenario,
                seed,
                fault,
                undeclared,
                exe,
            }) {
                Ok(dir) => {
                    println!("{}", dir.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e:#}");
                    ExitCode::from(2)
                }
            }
        }

        Command::Deploy { out, damage, teardown, config, scenario, seed } => {
            let damage = match damage.as_deref().map(deployment::Damage::parse) {
                Some(Some(d)) => Some(d),
                Some(None) => {
                    eprintln!("unknown damage");
                    return ExitCode::from(2);
                }
                None => None,
            };
            let exe = match std::env::current_exe() {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("cannot find this binary: {e}");
                    return ExitCode::from(2);
                }
            };
            match deployment::run(deployment::Options {
                out,
                config,
                scenario,
                seed,
                exe,
                damage,
                teardown,
            }) {
                Ok(dir) => {
                    println!("{}", dir.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e:#}");
                    ExitCode::from(2)
                }
            }
        }

        Command::Listen { port } => {
            // One dual-stack socket rather than one per family: what makes an observation
            // load-bearing is *which namespace* received the packet, and a second socket would
            // split that answer in two for no gain. `::` with `bindv6only=0` (which the
            // topology sets in every receiving namespace) takes both families; a host that
            // refuses the v6 bind falls back to v4 rather than failing a run that only sends v4.
            let socket = match UdpSocket::bind(("::", port)).or_else(|_| UdpSocket::bind(("0.0.0.0", port))) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("bind: {e}");
                    return ExitCode::from(2);
                }
            };
            // Announce the bind, so the harness can wait for a fact instead of sleeping. The
            // old 200ms guess was the only real race left in the observation path, and when it
            // lost, a packet that arrived before the socket existed read as a drop.
            println!("{}", serde_json::json!({"ready": true, "port": port}));
            use std::io::Write as _;
            let _ = std::io::stdout().flush();

            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf) else { continue };
                let Ok(text) = std::str::from_utf8(&buf[..n]) else { continue };
                let Some((tag, dst, dport)) = parse_probe(text) else { continue };
                // A v4 packet arriving on the dual-stack socket is reported as
                // `::ffff:a.b.c.d`; unmap it so the same probe reads the same way whichever
                // socket happened to receive it.
                let src = match from.ip() {
                    std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                        Some(v4) => std::net::IpAddr::V4(v4),
                        None => std::net::IpAddr::V6(v6),
                    },
                    other => other,
                };
                let line = serde_json::json!({
                    "tag": tag,
                    "src": src.to_string(),
                    "dst": dst,
                    "dport": dport,
                });
                println!("{line}");
                // Unbuffered: the harness is waiting on this line, not on the process.
                let _ = std::io::Write::flush(&mut std::io::stdout());
            }
        }

        Command::Send { to, payload, sport } => {
            let Some((host, port)) = to.rsplit_once(':') else {
                eprintln!("--to must be ip:port (v6 bracketed)");
                return ExitCode::from(2);
            };
            let Ok(port) = port.parse::<u16>() else {
                eprintln!("--to must be ip:port (v6 bracketed)");
                return ExitCode::from(2);
            };
            // `[2001:db8::1]:4444` splits correctly on the last colon, but the brackets are
            // part of the socket-address spelling, not of the address.
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let Ok(dst) = host.parse::<std::net::IpAddr>() else {
                eprintln!("--to must be ip:port (v6 bracketed)");
                return ExitCode::from(2);
            };
            // The bind has to match the destination's family, and the source port has to
            // survive it: a continuation is only a continuation if the five-tuple is the same.
            let bind = match dst {
                std::net::IpAddr::V4(_) => format!("0.0.0.0:{}", sport.unwrap_or(0)),
                std::net::IpAddr::V6(_) => format!("[::]:{}", sport.unwrap_or(0)),
            };
            let socket = match UdpSocket::bind(&bind) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("bind {bind}: {e}");
                    return ExitCode::from(2);
                }
            };
            let body = probe_payload(&payload, host, port);
            match socket.send_to(body.as_bytes(), (dst, port)) {
                Ok(_) => ExitCode::SUCCESS,
                Err(e) => {
                    // A destination with no route is a legitimate outcome for a probe that is
                    // supposed to go nowhere; the observers decide what it means.
                    eprintln!("send to {to}: {e}");
                    ExitCode::SUCCESS
                }
            }
        }

        Command::Summarize { bundle } => match LoadedRun::load(&bundle) {
            Ok(run) => {
                println!("run:      {}", run.meta.run_id);
                println!("scenario: {}", run.meta.scenario_id);
                println!("seed:     {}", run.meta.seed);
                println!("source:   {}", run.meta.source);
                println!("software: {} ({})", run.meta.software.version, run.meta.software.git_sha);
                println!("harness:  {}", run.meta.harness_rev);
                println!("host:     {} on {}", run.meta.host.kernel, run.meta.host.hostname);
                println!("events:   {}", run.meta.events.count);
                println!("plans:    {}", run.plans.len());
                println!("snapshots:{}", run.snapshots.len());
                println!("drift:    {} distinct", run.drift.len());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(2)
            }
        },
    }
}
