// Typed client for the vpngw management API. Shapes mirror the axum handlers in
// src/api/mod.rs — keep them in sync when the Rust side changes.

import { lock } from "./auth";

export interface Upstream {
  name: string;
  endpoint: string;
  /** Auto-allocated routing-table id; null until the traffic plane has assigned one. */
  table: number | null;
}

export interface Status {
  /** The plan generation these values were compiled for. Everything routing-related here comes
   *  from that one snapshot, so it cannot mix a new default egress with an old rule table. */
  generation: number;
  wg_interface: string;
  wg_address: string;
  upstream_endpoint: string;
  upstreams: Upstream[];
  default_egress: string;
  uplink: string;
  dns_listen: string;
  dns_upstreams: string[];
  direct_domains: number;
  direct_cidrs: number;
  routing_rules: number;
  peers_total: number;
  peers_enabled: number;
}

export interface Peer {
  name: string;
  public_key: string;
  address: string;
  address6?: string | null;
  enabled: boolean;
  created_at: number;
  /**
   * Whether the gateway holds this peer's private key, i.e. whether a client config can be
   * rendered for it. The listing never carries the key itself — fetch /config or /qr for
   * one device when the user asks.
   */
  has_private_key?: boolean;
}

/** `POST /api/peers`: the one response that carries the new device's keys. */
export interface PeerCreated extends Peer {
  private_key?: string;
  preshared_key?: string;
}

/** `GET /api/traffic/history`: parallel arrays, one entry per `step` seconds. */
export interface TrafficSeries {
  step: number;
  ts: number[];
  up: number[];
  down: number[];
  /** Per device public key: `[up, down]` at each `ts`. */
  devices: Record<string, [number, number][]>;
}

export type TrafficWindow = "10m" | "1h" | "24h";

/** Live WireGuard transfer/handshake stats for one peer. */
export interface PeerStat {
  public_key: string;
  rx_bytes: number;
  tx_bytes: number;
  last_handshake_secs: number | null;
}

export interface DeviceRef {
  public_key: string;
  name: string;
}

/** One live connection from the kernel conntrack table, attributed to a device. */
export interface Connection {
  device: DeviceRef | null;
  src_ip: string;
  src_port: number;
  proto: string;
  dst_ip: string;
  dst_port: number;
  host: string | null;
  up_bytes: number;
  down_bytes: number;
  up_packets: number;
  down_packets: number;
  state: string | null;
  mark: number;
  /** Egress this flow was routed through (e.g. "airvpn", "direct"), or null if unknown. */
  egress: string | null;
}

export interface DeviceRate {
  public_key: string;
  up_bps: number;
  down_bps: number;
  up_total: number;
  down_total: number;
  last_handshake_secs: number | null;
}

export interface Traffic {
  ts: number;
  up_bps: number;
  down_bps: number;
  devices: DeviceRate[];
}

// --- compiled rules ----------------------------------------------------------

export type MatcherKind = "domain" | "keyword" | "regex" | "cidr";

/** How the matcher's layer resolves competition.
 *
 *  There is no single rule priority in the daemon: destinations are matched by every containing
 *  nftables set with the *last* write winning, while domains are matched by the *first* accepting
 *  route. Reporting one invented number would misdescribe both. */
export type Precedence = "last-write-wins" | "most-specific-wins";

export type RuleOrigin =
  | { source: "config" }
  | { source: "rule_set"; url: string };

export interface RuleEntry {
  id: string;
  rule: number;
  kind: MatcherKind;
  match: string;
  action: string;
  upstream?: string;
  origin: RuleOrigin[];
  /** Position in its layer's evaluation order. Not a priority. */
  evaluation_order: number;
  precedence: Precedence;
  dynamic: boolean;
}

export interface RulesPage {
  /** The plan generation these were compiled for. */
  generation: number;
  /** The resolver overlay's revision, which moves independently of the generation. */
  dynamic_revision: number;
  default_egress: string;
  uplink?: string;
  total: number;
  matched: number;
  offset: number;
  limit: number;
  rules: RuleEntry[];
  origins: string[];
  actions: string[];
}

export interface DomainMatch {
  evaluation_order: number;
  kind: string;
  match: string;
  egress: string;
  winner: boolean;
  /** Where the matcher came from: the hand-written config, or a rule-set. */
  origin: RuleOrigin[];
}

/** Why the packet layer settled on its mark (`net::sim::Reason`). */
export interface IpReason {
  reason:
    | "ct_pinned"
    | "ct_pinned_default"
    | "static_set"
    | "dynamic_set"
    | "unmatched"
    | "stale_mark"
    | "local_address"
    | "martian"
    | "dns_intercept";
  detail?: string | number;
}

/** What ultimately happens to the packet (`net::sim::Disposition`). */
export interface IpDisposition {
  disposition: "forwarded" | "redirected" | "dropped" | "local" | "unroutable";
}

export interface SetHit {
  order: number;
  set: string;
  dynamic: boolean;
  prefix: string;
  target: string;
  mark: number;
}

export interface Lookup {
  generation: number;
  domain?: {
    domain: string;
    egress: string;
    precedence: Precedence;
    matches: DomainMatch[];
  };
  ip?: {
    ip: string;
    egress: string;
    precedence: Precedence;
    mark: number;
    table: number;
    oif?: string;
    reason: IpReason;
    disposition: IpDisposition;
    matches: SetHit[];
  };
  /** Only set when both a domain and an IP were supplied — with one there is nothing to compare. */
  agree?: boolean;
  note: string;
}

export interface RulesFilter {
  q?: string;
  action?: string;
  origin?: string;
  kind?: string;
  offset?: number;
  limit?: number;
}

/** A label for where a matcher came from: the rule-set's file name, or `config`. */
export function originLabel(o: RuleOrigin): string {
  if (o.source === "config") return "config";
  return (o.url.split("/").pop() ?? o.url).replace(/\.srs$/i, "");
}

// --- configuration -----------------------------------------------------------

export interface ConfigView {
  /** The file inside the daemon's filesystem — under Docker, not a path on the host. */
  path: string;
  writable: boolean;
  readonly_reason?: string;
  /** The configuration with every secret rendered as `<redacted>`.
   *
   *  Send it back with the sentinel in place and the existing secret is kept; replace it and the
   *  replacement is used. */
  yaml: string;
  generation: number;
}

export interface ConfigOutcome {
  ok: boolean;
  applied: boolean;
  restart_required: string[];
  generation?: number;
  /** Null when there was nothing to converge — no kernel, or a resolver-only change. */
  converged?: boolean | null;
  detail: string;
}

/** An external sing-box `.srs` rule-set pulled into a routing rule. */
export interface RuleSetRef {
  url: string;
  refresh_hours: number;
}

/** One routing carve-out, with matchers already merged from its rule-sets at startup. */
export interface RoutingRule {
  to: string;
  cidrs: string[];
  domains: string[];
  domain_keywords: string[];
  domain_regexes: string[];
  rule_sets: RuleSetRef[];
}

/** The effective routing table: resolved default egress plus every carve-out rule. */
export interface Rules {
  default_egress: string;
  uplink: string;
  rules: RoutingRule[];
}

/** One recent DNS lookup by a device. */
export interface QueryRecord {
  ts: number;
  name: string;
  qtype: string;
  answers: string[];
}

// --- control plane -----------------------------------------------------------

export type Phase = "converged" | "reconciling" | "degraded";
export type Subsystem =
  | "firewall"
  | "routing"
  | "upstream"
  | "egress_routes"
  | "device";

/** One way the kernel differs from the plan.
 *
 *  `kind` and `detail` are a frozen contract; `subsystem` was added when the per-actor view
 *  landed. `detail` is prose except for FirewallUnknownObjects, which carries a list. */
export interface Drift {
  kind: string;
  detail?: string | string[];
  subsystem: Subsystem;
}

/** Per-plane health. Each is a real kernel read, not a derived opinion. */
export interface Planes {
  device: boolean;
  traffic: boolean;
  routing: boolean;
  firewall: boolean;
  resolver: boolean;
}

export interface UpstreamHealth {
  name: string;
  structural_ok: boolean;
  suspect: boolean;
  last_handshake_age_secs: number | null;
  /** Why `suspect` is what it is, in words — the field exists so a red verdict explains itself. */
  evidence: string;
  suspect_passes: number;
}

export interface ControllerRunning {
  phase: Phase;
  desired_generation: number;
  observed_generation: number;
  last_observed_secs: number | null;
  /** Absolute unix seconds; preferred over the relative form, which freezes between passes. */
  last_observed_at: number | null;
  last_pass_at: number | null;
  last_converged_at: number | null;
  last_pass_ms: number | null;
  pass: number;
  consecutive_non_converged_passes: number;
  drift: Drift[];
  failed: string[];
  planes: Planes;
  upstreams: UpstreamHealth[];
}

/** `--no-kernel`: no kernel state is managed, so there is nothing to be healthy about. */
export interface ControllerDisabled {
  phase: "disabled";
  detail: string;
}

export type Controller = ControllerRunning | ControllerDisabled;

export const isDisabled = (c: Controller): c is ControllerDisabled =>
  c.phase === "disabled";

export type EventResult =
  | "started"
  | "succeeded"
  | "failed"
  | "skipped"
  | "info"
  | "warning";

export interface ControllerEvent {
  seq: number;
  timestamp: number;
  actor?: string;
  kind: string;
  reason: string;
  action?: string;
  result: EventResult;
  generation?: number;
  detail?: string;
}

export type EvidencePhase = "recording" | "degraded" | "disabled";

export interface EvidenceStatus {
  phase: EvidencePhase;
  detail?: string;
  session_id?: string;
  segment?: number;
  run_id?: string;
  /** Path inside the container, which is not the host's filesystem. */
  dir?: string;
  root?: string;
  events: number;
  bytes: number;
  artifacts: number;
  age_secs: number;
  segment_byte_limit: number;
  segment_age_limit_secs: number;
  max_total_bytes: number;
  keep_segments: number;
  rotations: number;
  degraded_since?: number;
}

export interface Version {
  version: string;
  git_sha: string;
}

/** The compiled desired state. Serialized from a record that has nowhere to put a private key —
 *  the fields worth reading are the ones that do not appear in config.yaml at all. */
export interface PlanView {
  generation: number;
  detail?: string;
  identity?: string;
  plan?: {
    firewall?: {
      wg?: string;
      uplink?: string;
      direct_mark?: number;
      killswitch?: boolean;
      known_marks?: number[];
      steer_order?: string[];
      sets?: { name: string; family: string; target: string; mark: number }[];
    };
    routing?: {
      rules?: { table: number; priority: number }[];
      routes?: { table: number; oif: string; family: string }[];
    };
    upstreams?: { name: string; iface: string; mark: number; table: number }[];
    device?: { iface: string; listen_port: number };
  };
}

// The token this API once required was kept here; drop a stale copy so it does not linger.
try {
  localStorage.removeItem("vpngw.token");
} catch {
  /* storage blocked */
}

/** Thrown on a 401: a passkey is registered and this browser has no session. */
export class UnauthorizedError extends Error {
  constructor() {
    super("log in with a passkey");
    this.name = "UnauthorizedError";
  }
}

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (res.status === 401) {
    // Raises the login screen. Its visibility is held in `auth`, not derived from this error.
    lock();
    throw new UnauthorizedError();
  }
  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    throw new Error(detail || `${res.status} ${res.statusText}`);
  }
  const ct = res.headers.get("content-type") ?? "";
  return (ct.includes("json") ? res.json() : res.text()) as Promise<T>;
}

const json = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});

export interface AuthStatus {
  /** `ui.passkey` is configured. */
  available: boolean;
  /** A passkey is registered, so the API needs a session. */
  enrolled: boolean;
  authenticated: boolean;
  origin?: string;
}

export interface PasskeyInfo {
  id: string;
  name: string;
  created_at: number;
  last_used_at?: number;
}

export interface Ceremony {
  id: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  options: any;
}

export const api = {
  authStatus: () => req<AuthStatus>("/api/auth/status"),
  registerStart: (name: string) => req<Ceremony>("/api/auth/register/start", json({ name })),
  registerFinish: (id: string, credential: unknown) =>
    req<PasskeyInfo>("/api/auth/register/finish", json({ id, credential })),
  loginStart: () => req<Ceremony>("/api/auth/login/start", json({})),
  loginFinish: (id: string, credential: unknown) =>
    req<void>("/api/auth/login/finish", json({ id, credential })),
  logout: () => req<void>("/api/auth/logout", json({})),
  passkeys: () => req<PasskeyInfo[]>("/api/auth/passkeys"),
  deletePasskey: (id: string) =>
    req<void>(`/api/auth/passkeys/${encodeURIComponent(id)}`, { method: "DELETE" }),

  status: () => req<Status>("/api/status"),
  controller: () => req<Controller>("/api/controller"),
  controllerEvents: () =>
    req<{ events: ControllerEvent[] }>("/api/controller/events"),
  evidence: () => req<EvidenceStatus>("/api/evidence"),
  version: () => req<Version>("/api/version"),
  rules: (f: RulesFilter = {}) => {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(f)) {
      if (v !== undefined && v !== "") p.set(k, String(v));
    }
    const qs = p.toString();
    return req<RulesPage>(`/api/rules${qs ? `?${qs}` : ""}`);
  },
  lookup: (target: { dst?: string; domain?: string; ip?: string }) => {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(target)) if (v) p.set(k, v);
    return req<Lookup>(`/api/rules/lookup?${p.toString()}`);
  },
  plan: () => req<PlanView>("/api/plan"),
  config: () => req<ConfigView>("/api/config"),
  configValidate: (yaml: string) =>
    req<ConfigOutcome>("/api/config/validate", json({ yaml })),
  configApply: (yaml: string) => req<ConfigOutcome>("/api/config/apply", json({ yaml })),
  peers: () => req<Peer[]>("/api/peers"),
  wgStats: () => req<PeerStat[]>("/api/wg/stats"),
  connections: () => req<Connection[]>("/api/connections"),
  traffic: () => req<Traffic>("/api/traffic"),
  trafficHistory: (w: TrafficWindow) =>
    req<TrafficSeries>(`/api/traffic/history?window=${w}`),
  peerDns: (pk: string) =>
    req<QueryRecord[]>(`/api/peers/${encodeURIComponent(pk)}/dns`),

  addPeer: (name: string) => req<PeerCreated>("/api/peers", json({ name })),
  renamePeer: (pk: string, name: string) =>
    req<void>(`/api/peers/${encodeURIComponent(pk)}`, { ...json({ name }), method: "PATCH" }),
  deletePeer: (pk: string) =>
    req<void>(`/api/peers/${encodeURIComponent(pk)}`, { method: "DELETE" }),
  setEnabled: (pk: string, enabled: boolean) =>
    req<void>(`/api/peers/${encodeURIComponent(pk)}/enabled`, json({ enabled })),
  peerConfig: (pk: string) =>
    req<string>(`/api/peers/${encodeURIComponent(pk)}/config`),
  /** The QR as an SVG string, so a failure surfaces as a query error rather than a broken image. */
  peerQr: (pk: string) => req<string>(`/api/peers/${encodeURIComponent(pk)}/qr`),
};
