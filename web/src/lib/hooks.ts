// TanStack Query hooks: polling, caching, retries and loading/error state all handled
// by the library. Each hook picks a refetch interval matched to how fast its data moves.

import {
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { notifications } from "@mantine/notifications";
import { api } from "./api";
import type { RulesFilter, TrafficWindow } from "./api";

export const keys = {
  status: ["status"] as const,
  rules: ["rules"] as const,
  peers: ["peers"] as const,
  wgStats: ["wgStats"] as const,
  connections: ["connections"] as const,
  traffic: ["traffic"] as const,
  controller: ["controller"] as const,
  controllerEvents: ["controllerEvents"] as const,
  evidence: ["evidence"] as const,
  version: ["version"] as const,
  lookup: ["lookup"] as const,
  plan: ["plan"] as const,
  config: ["config"] as const,
  peerDns: (pk: string) => ["peerDns", pk] as const,
};

export const useStatus = () =>
  useQuery({
    queryKey: keys.status,
    queryFn: api.status,
    refetchInterval: 5000,
  });

export const usePeers = () =>
  useQuery({ queryKey: keys.peers, queryFn: api.peers, refetchInterval: 5000 });

// The compiled rules of one generation, filtered and paged server-side.
//
// The merged table can reach hundreds of thousands of matchers once a large rule-set is
// configured, so the filtering happens on the daemon; shipping the whole thing to a browser on
// every poll and filtering here is what the old view did, and it is why it had to cap what it
// rendered and lie about the totals.
//
// `keepPreviousData` keeps the table on screen while a keystroke re-queries, instead of
// flashing a skeleton on every character.
export const useRules = (filter: RulesFilter) =>
  useQuery({
    queryKey: [...keys.rules, filter] as const,
    queryFn: () => api.rules(filter),
    placeholderData: (prev) => prev,
    refetchInterval: 30000,
  });

/** A destination's route, answered by the daemon's own matchers. Only runs once asked. */
export const useLookup = (target: { domain?: string; ip?: string }, enabled: boolean) =>
  useQuery({
    queryKey: [...keys.lookup, target] as const,
    queryFn: () => api.lookup(target),
    enabled,
  });

/// The configuration on disk. Slow-moving, and re-fetched after an apply rather than polled.
export const useConfig = () =>
  useQuery({
    queryKey: keys.config,
    queryFn: api.config,
    refetchInterval: false,
  });

export const usePlan = () =>
  useQuery({ queryKey: keys.plan, queryFn: api.plan, refetchInterval: 30000 });

export const useWgStats = () =>
  useQuery({ queryKey: keys.wgStats, queryFn: api.wgStats, refetchInterval: 3000 });

/** Live flows. `live: false` stops polling — the dashboard's table passes its visibility, so
 *  a card scrolled out of view does not refetch the whole conntrack table every 2 s. */
export const useConnections = (live = true) =>
  useQuery({
    queryKey: keys.connections,
    queryFn: api.connections,
    refetchInterval: live ? 2000 : false,
  });

/** Throughput history. The 10-minute series moves every second; the minute series once a
 *  minute, so it is polled accordingly. */
export const useTrafficHistory = (w: TrafficWindow) =>
  useQuery({
    queryKey: ["trafficHistory", w],
    queryFn: () => api.trafficHistory(w),
    refetchInterval: w === "10m" ? 3000 : 30000,
  });

export const useTraffic = () =>
  useQuery({ queryKey: keys.traffic, queryFn: api.traffic, refetchInterval: 1000 });

// The controller's safety-net tick is 60s and any event short-circuits it, so polling faster
// than the status view refreshes buys nothing.
export const useController = () =>
  useQuery({
    queryKey: keys.controller,
    queryFn: api.controller,
    refetchInterval: 5000,
  });

export const useControllerEvents = () =>
  useQuery({
    queryKey: keys.controllerEvents,
    queryFn: api.controllerEvents,
    refetchInterval: 5000,
  });

// Counters and a byte total, not a live scope.
export const useEvidence = () =>
  useQuery({
    queryKey: keys.evidence,
    queryFn: api.evidence,
    refetchInterval: 10000,
  });

// The build cannot change without a restart, which drops the connection anyway.
export const useVersion = () =>
  useQuery({
    queryKey: keys.version,
    queryFn: api.version,
    staleTime: Infinity,
    refetchInterval: false,
  });

export const usePeerDns = (pk: string, enabled: boolean) =>
  useQuery({
    queryKey: keys.peerDns(pk),
    queryFn: () => api.peerDns(pk),
    enabled,
    refetchInterval: 3000,
  });

/** Wrap a peer-mutating action: run it, surface errors as a toast, then refresh the
 *  peer-related queries. Keeps every mutation site free of boilerplate. */
export function usePeerMutation<Args extends unknown[], R = unknown>(
  fn: (...args: Args) => Promise<R>,
  opts: { success?: string; error: string } = { error: "Action failed" },
) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (args: Args) => fn(...args),
    onSuccess: () => {
      if (opts.success)
        notifications.show({ message: opts.success, color: "green" });
      qc.invalidateQueries({ queryKey: keys.peers });
      qc.invalidateQueries({ queryKey: keys.status });
      qc.invalidateQueries({ queryKey: keys.wgStats });
    },
    onError: (e: unknown) =>
      notifications.show({
        title: opts.error,
        message: e instanceof Error ? e.message : String(e),
        color: "red",
      }),
  });
}
