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
        /// Which transport to receive on. `udp` is the default and what every probe uses;
        /// `tcp` exists because a connection-oriented flow is the one that can be *held open*
        /// while the policy changes under it, which no datagram can demonstrate.
        #[arg(long, default_value = "udp")]
        proto: String,
    },
    /// Run E3 scenarios by name or profile, or replay a persisted definition.
    ///
    /// The tiers are the usual way in; this is for reproducing one failure without paying for
    /// the rest, and for checking that a scenario still expands to what a saved run recorded.
    Scenario {
        /// Only scenarios whose name contains this.
        #[arg(long)]
        name: Option<String>,
        /// Which profile's scenarios to run.
        #[arg(long, default_value = "functional")]
        profile: String,
        /// A `scenario.json` from a previous run. Refuses to run if the scenario has since been
        /// edited into something that no longer expands the same way.
        #[arg(long)]
        replay: Option<PathBuf>,
        /// The lab configuration.
        #[arg(long, default_value = "tests/fixtures/e3-lab.yaml")]
        config: PathBuf,
        /// Where to write the bundles.
        #[arg(long)]
        out: PathBuf,
    },
    /// Drive a batch of flows from one process, reporting each on stdout as one JSON line.
    ///
    /// The concurrent counterpart of `send`. Spawning a process per flow costs more than the
    /// window a scenario is trying to create — five hundred `fork`/`exec` pairs take longer than
    /// the reconcile pass they are supposed to overlap with — so a burst has to come from one
    /// process, and the flows have to stay individually attributable inside it. Each carries its
    /// own tag, which is the flow id, and that is what an observation is matched on.
    ///
    /// Run inside the client namespace by the harness; not meant to be invoked by hand.
    Load {
        /// A JSON `LoadSpec`.
        #[arg(long)]
        spec: PathBuf,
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

/// Run or replay E3 scenarios.
///
/// # What replay checks, and what it deliberately does not
///
/// It does not interpret the persisted step strings. Expansion is a pure function of the scenario
/// definition — `expanding_a_scenario_does_not_read_the_seed` is what keeps it so — which makes
/// running the named scenario today *equivalent* to replaying its steps, and a step-string
/// interpreter a second implementation of the step list to keep in sync.
///
/// What it does check is the thing that actually goes wrong: whether the scenario still expands
/// to what the saved run recorded. A scenario edited after a failure no longer reproduces that
/// failure, and a replay that quietly ran the *new* one would be the worst possible answer —
/// a green result for a question nobody asked. So a mismatch refuses, and says which step moved.
fn scenario(
    name: Option<String>,
    profile: &str,
    replay: Option<PathBuf>,
    config: &std::path::Path,
    out: &std::path::Path,
) -> ExitCode {
    use vpngw::verify::harness::scenario::profile::Profile;
    use vpngw::verify::harness::scenario::real::RealBackend;
    use vpngw::verify::harness::scenario::{driver, scenarios_for, BackendKind, ScenarioDefinition};

    let (profile, mut name, mut seed) = match &replay {
        Some(path) => {
            let def: ScenarioDefinition = match std::fs::read(path)
                .map_err(|e| e.to_string())
                .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
            {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("reading {}: {e}", path.display());
                    return ExitCode::from(2);
                }
            };
            let p = match def.profile.as_str() {
                "concurrency" => Profile::Concurrency,
                "soak" => Profile::Soak,
                _ => Profile::Functional,
            };
            // The check that makes replay mean something.
            let Some(current) = scenarios_for(p).into_iter().find(|s| s.name == def.scenario)
            else {
                eprintln!(
                    "{} names scenario {:?}, which no longer exists in the {p} profile",
                    path.display(),
                    def.scenario
                );
                return ExitCode::from(2);
            };
            let now: Vec<String> = current.expanded().iter().map(|s| s.describe()).collect();
            if now != def.steps {
                eprintln!(
                    "{} was recorded from a different version of {:?}, so replaying it would \
                     run a scenario nobody asked about.",
                    path.display(),
                    def.scenario
                );
                for (i, (was, is)) in def.steps.iter().zip(now.iter()).enumerate() {
                    if was != is {
                        eprintln!("  step {i}: recorded {was}, now {is}");
                    }
                }
                if def.steps.len() != now.len() {
                    eprintln!(
                        "  recorded {} steps, now {}",
                        def.steps.len(),
                        now.len()
                    );
                }
                return ExitCode::from(2);
            }
            println!("replaying {} ({} steps unchanged)", def.scenario, now.len());
            (p, Some(def.scenario), def.seed)
        }
        None => {
            let p = match profile {
                "concurrency" => Profile::Concurrency,
                "soak" => Profile::Soak,
                "functional" => Profile::Functional,
                other => {
                    eprintln!("--profile must be functional, concurrency or soak, not {other:?}");
                    return ExitCode::from(2);
                }
            };
            (p, name, 42)
        }
    };
    if name.as_deref() == Some("") {
        name = None;
    }
    if seed == 0 {
        seed = 42;
    }

    // This binary, re-executed inside namespaces to listen and to send. `current_exe` rather
    // than a build-time path: the tiers get theirs from cargo, and by the time *this* subcommand
    // is running by hand the only reliable answer is where it is running from.
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cannot find this executable, which the harness re-executes: {e}");
            return ExitCode::from(2);
        }
    };

    let mut failures = 0usize;
    for s in scenarios_for(profile) {
        if !s.backends.claims(BackendKind::Real) {
            continue;
        }
        if name.as_ref().is_some_and(|n| !s.name.contains(n.as_str())) {
            continue;
        }
        let dir = out.join(s.name);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            eprintln!("{}: {e}", dir.display());
            return ExitCode::from(2);
        }
        let mut backend = match RealBackend::start(&dir, s.name, &exe, config, s.template) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("{}: real backend: {e:#}", s.name);
                failures += 1;
                continue;
            }
        };
        match driver::run(&s, &mut backend, vpngw_evidence::ids::Seed(seed)) {
            Ok(driver::Run::Ran(o)) => {
                println!("{:<40} {:?}  {}", s.name, o.outcome(), o.ledger.summary().human());
            }
            Ok(driver::Run::NotApplicable(na)) => println!("{na}"),
            Err(e) => {
                eprintln!("{e}");
                failures += 1;
            }
        }
    }
    if failures > 0 {
        eprintln!("{failures} scenario(s) failed");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// Receive tagged probes over TCP, reporting each exactly as the UDP listener does.
///
/// One line per *connection*, not per byte: a flow is the connection, and reporting a second
/// sighting for a keepalive would make one flow look like two on the same path.
fn listen_tcp(port: u16) -> ExitCode {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    let listener = match TcpListener::bind(("::", port))
        .or_else(|_| TcpListener::bind(("0.0.0.0", port)))
    {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind: {e}");
            return ExitCode::from(2);
        }
    };
    println!("{}", serde_json::json!({"ready": true, "port": port, "proto": "tcp"}));
    let _ = std::io::Write::flush(&mut std::io::stdout());

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let Ok(peer) = stream.peer_addr() else { continue };
        // A short read timeout, so a client that connects and never speaks cannot wedge the
        // listener. A connection that says nothing is not a sighting: the tag is what ties an
        // observation to a flow, and an untagged arrival could belong to any of them.
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            continue;
        }
        let Some((tag, dst, dport)) = parse_probe(&line) else { continue };
        let src = unmap(peer.ip());
        println!(
            "{}",
            serde_json::json!({
                "tag": tag, "src": src.to_string(), "dst": dst, "dport": dport, "tcp": true,
            })
        );
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }
    ExitCode::SUCCESS
}

/// Drive a batch of flows, bounded by the spec's own concurrency limit.
///
/// The lifecycle lines are the whole reason this is not just a loop over `send`: a scenario has
/// to be able to wait for *a fact* — every flow is open — before it injects a fault, and a sleep
/// long enough to be safe is also long enough for the short flows to have finished. `ready`
/// means every flow in this batch has had its first packet sent; `done` means the batch is over.
fn load(spec_path: &std::path::Path) -> ExitCode {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    let spec: vpngw::verify::harness::flows::LoadSpec =
        match std::fs::read(spec_path).map_err(|e| e.to_string()).and_then(|b| {
            serde_json::from_slice(&b).map_err(|e| e.to_string())
        }) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("reading {}: {e}", spec_path.display());
                return ExitCode::from(2);
            }
        };

    // One shared, locked stdout. Interleaved partial lines from many threads would be
    // unparseable, and the harness reads this stream line by line.
    let out = Arc::new(Mutex::new(std::io::stdout()));
    let emit = |out: &Arc<Mutex<std::io::Stdout>>, v: serde_json::Value| {
        if let Ok(mut o) = out.lock() {
            let _ = writeln!(o, "{v}");
            let _ = o.flush();
        }
    };

    let concurrency = spec.concurrency.max(1);
    let first_sent = Arc::new(AtomicUsize::new(0));
    let total = spec.flows.len();
    let mut handles = Vec::new();

    for chunk in spec.flows.chunks(total.div_ceil(concurrency).max(1)) {
        let flows = chunk.to_vec();
        let out = out.clone();
        let first_sent = first_sent.clone();
        handles.push(std::thread::spawn(move || {
            // One socket per flow, held for the flow's whole life. That is what makes a
            // long-lived flow an actual conntrack entry rather than a series of unrelated
            // packets that happen to share a five-tuple.
            for f in &flows {
                match open_flow(f) {
                    Ok(sender) => {
                        emit(
                            &out,
                            serde_json::json!({"event": "established", "flow": f.id.get()}),
                        );
                        for seq in 0..f.lifetime.packets() {
                            if let Err(e) = sender.send(f) {
                                emit(
                                    &out,
                                    serde_json::json!({
                                        "event": "error", "flow": f.id.get(),
                                        "seq": seq, "detail": e,
                                    }),
                                );
                                break;
                            }
                            if seq == 0 {
                                first_sent.fetch_add(1, Ordering::SeqCst);
                            }
                            emit(
                                &out,
                                serde_json::json!({
                                    "event": "sent", "flow": f.id.get(), "seq": seq,
                                }),
                            );
                            let gap = f.lifetime.interval_ms();
                            if gap > 0 && seq + 1 < f.lifetime.packets() {
                                std::thread::sleep(std::time::Duration::from_millis(gap as u64));
                            }
                        }
                    }
                    Err(e) => emit(
                        &out,
                        serde_json::json!({
                            "event": "error", "flow": f.id.get(), "detail": e,
                        }),
                    ),
                }
            }
        }));
    }

    // No aggregate `ready` line. This driver runs its batch to completion, so a "ready" emitted
    // after the joins would arrive at the same moment as `done` and mean nothing — and a
    // readiness signal that fires when the work is over is worse than none, because somebody
    // will eventually wait on it believing the load is only just starting. Per-flow
    // `established` lines are the honest readiness signal; `done` is the completion contract.
    for h in handles {
        let _ = h.join();
    }
    let started = first_sent.load(Ordering::SeqCst);
    emit(&out, serde_json::json!({"event": "done", "flows": total, "started": started}));
    ExitCode::SUCCESS
}

/// A socket bound to one flow's source port, ready to carry its packets.
enum FlowSender {
    Udp(UdpSocket, std::net::SocketAddr),
    Tcp(std::net::TcpStream),
}

impl FlowSender {
    fn send(&self, f: &vpngw::verify::harness::flows::FlowSpec) -> Result<(), String> {
        use std::io::Write as _;
        // The spec's own tag, never one derived here. The observer matches on this exact
        // string, and a sender that computed its own would be free to compute a different one —
        // which is how four hundred flows once came back unobserved, indistinguishable from a
        // gateway that dropped every packet.
        let body = probe_payload(&f.tag, &f.dst, f.dport);
        match self {
            FlowSender::Udp(s, to) => s.send_to(body.as_bytes(), to).map(|_| ()),
            FlowSender::Tcp(s) => (&mut &*s).write_all(format!("{body}\n").as_bytes()),
        }
        .map_err(|e| e.to_string())
    }
}

/// How long to wait for a TCP connection before calling the flow unopenable.
///
/// Bounded, and short. The kernel's own default is over two minutes — longer than any scenario —
/// so an unreachable destination would stall the batch rather than reporting itself. A flow that
/// cannot connect is a legitimate outcome for a probe that is *supposed* to go nowhere; the
/// observers decide what it means, and the timeout only decides how long that takes.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(800);

fn open_flow(f: &vpngw::verify::harness::flows::FlowSpec) -> Result<FlowSender, String> {
    use vpngw_evidence::dataplane::Proto;

    let dst: std::net::IpAddr = f.dst.parse().map_err(|_| format!("bad address {}", f.dst))?;
    let to = std::net::SocketAddr::new(dst, f.dport);
    match f.proto {
        // The source port is left to the kernel, and `FlowSpec::sport` is advisory here.
        // Pinning it would need a raw `bind` before `connect`, which std does not expose and
        // which no dependency in this tree provides — and nothing keys on a TCP source port:
        // conntrack-mark forging matches `udp sport`, and a TCP continuation is the *held-open
        // connection*, which is the conntrack entry itself. What identifies the flow is the tag
        // in its payload, exactly as for UDP.
        Proto::Tcp => std::net::TcpStream::connect_timeout(&to, CONNECT_TIMEOUT)
            .map(FlowSender::Tcp)
            .map_err(|e| e.to_string()),
        _ => {
            // UDP does bind its source port: a continuation is only a continuation if the
            // five-tuple survived, and `forge_ct_mark` matches on it.
            let bind = match dst {
                std::net::IpAddr::V4(_) => format!("0.0.0.0:{}", f.sport),
                std::net::IpAddr::V6(_) => format!("[::]:{}", f.sport),
            };
            let s = UdpSocket::bind(&bind).map_err(|e| format!("bind {bind}: {e}"))?;
            Ok(FlowSender::Udp(s, to))
        }
    }
}

/// A v4 packet on a dual-stack socket arrives as `::ffff:a.b.c.d`; report it as v4.
fn unmap(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(v6),
        },
        other => other,
    }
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

        Command::Scenario { name, profile, replay, config, out } => {
            scenario(name, &profile, replay, &config, &out)
        }

        Command::Listen { port, proto } if proto == "tcp" => listen_tcp(port),

        Command::Load { spec } => load(&spec),

        Command::Listen { port, .. } => {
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
                    "tcp": false,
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
