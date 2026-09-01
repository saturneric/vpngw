// Typed client for the vpngw management API. Shapes mirror the axum handlers in
// src/api/mod.rs — keep them in sync when the Rust side changes.

export interface Upstream {
  name: string;
  endpoint: string;
  /** Auto-allocated routing-table id; null until the traffic plane has assigned one. */
  table: number | null;
}

export interface Status {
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

/**
 * The API bearer token, kept in localStorage.
 *
 * The daemon generates one on first boot and logs it; the user pastes it in once. Held per
 * browser rather than served to the page, since handing it out would defeat the point.
 */
const TOKEN_KEY = "vpngw.token";

export const auth = {
  get: (): string => {
    try {
      return localStorage.getItem(TOKEN_KEY) ?? "";
    } catch {
      return ""; // private mode / storage blocked
    }
  },
  set: (token: string) => {
    try {
      localStorage.setItem(TOKEN_KEY, token.trim());
    } catch {
      /* nothing we can do; requests will just 401 */
    }
  },
  clear: () => {
    try {
      localStorage.removeItem(TOKEN_KEY);
    } catch {
      /* ignore */
    }
  },
};

/** Thrown on a 401 so the UI can ask for the token instead of showing a generic error. */
export class UnauthorizedError extends Error {
  constructor() {
    super("unauthorized");
    this.name = "UnauthorizedError";
  }
}

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  const token = auth.get();
  const headers = new Headers(init?.headers);
  if (token) headers.set("authorization", `Bearer ${token}`);

  const res = await fetch(url, { ...init, headers });
  if (res.status === 401) throw new UnauthorizedError();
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

export const api = {
  status: () => req<Status>("/api/status"),
  rules: () => req<Rules>("/api/rules"),
  peers: () => req<Peer[]>("/api/peers"),
  wgStats: () => req<PeerStat[]>("/api/wg/stats"),
  connections: () => req<Connection[]>("/api/connections"),
  traffic: () => req<Traffic>("/api/traffic"),
  peerDns: (pk: string) =>
    req<QueryRecord[]>(`/api/peers/${encodeURIComponent(pk)}/dns`),

  addPeer: (name: string) => req<Peer>("/api/peers", json({ name })),
  deletePeer: (pk: string) =>
    req<void>(`/api/peers/${encodeURIComponent(pk)}`, { method: "DELETE" }),
  setEnabled: (pk: string, enabled: boolean) =>
    req<void>(`/api/peers/${encodeURIComponent(pk)}/enabled`, json({ enabled })),
  peerConfig: (pk: string) =>
    req<string>(`/api/peers/${encodeURIComponent(pk)}/config`),
  /**
   * The QR as an SVG string. Fetched rather than used as an `<img src>` so the request
   * carries the bearer token — a bare URL in `src` cannot, and would just 401.
   */
  peerQr: (pk: string) => req<string>(`/api/peers/${encodeURIComponent(pk)}/qr`),
};
