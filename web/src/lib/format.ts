// Small presentational formatters. Kept dependency-free and pure.

const UNITS = ["B", "KB", "MB", "GB", "TB", "PB"];

/** Human byte size, e.g. 1536 -> "1.5 KB". */
export function bytes(n: number): string {
  if (!n) return "0 B";
  const i = Math.min(UNITS.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  const v = n / 1024 ** i;
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${UNITS[i]}`;
}

/** Human throughput, e.g. 1536 -> "1.5 KB/s". */
export function rate(bps: number): string {
  return `${bytes(bps)}/s`;
}

/** Compact elapsed time from a count of seconds, e.g. 4500 -> "1h".
 *
 *  Distinct from `since`, which takes an absolute timestamp. Several APIs report an *age* the
 *  daemon measured itself — a WireGuard handshake age, a segment's age — and re-deriving those
 *  from the browser's clock would make them wrong by whatever the two clocks disagree about. */
export function duration(secs: number): string {
  if (secs < 60) return `${Math.max(0, Math.floor(secs))}s`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h`;
  return `${Math.floor(secs / 86400)}d`;
}

/** Compact relative time from a unix-seconds timestamp, e.g. "3m ago", "just now". */
export function since(unixSecs: number | null | undefined): string {
  if (!unixSecs) return "never";
  const s = Math.max(0, Math.floor(Date.now() / 1000) - unixSecs);
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

/** A peer counts as "online" if it handshook within the last ~3 minutes. */
export function isOnline(lastHandshakeSecs: number | null | undefined): boolean {
  if (!lastHandshakeSecs) return false;
  return Date.now() / 1000 - lastHandshakeSecs < 180;
}

/** Local clock time from unix seconds, e.g. "14:03:21". */
export function clock(unixSecs: number): string {
  return new Date(unixSecs * 1000).toLocaleTimeString();
}
