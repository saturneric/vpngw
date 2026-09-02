// TanStack Query hooks: polling, caching, retries and loading/error state all handled
// by the library. Each hook picks a refetch interval matched to how fast its data moves.

import {
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { notifications } from "@mantine/notifications";
import { api, UnauthorizedError } from "./api";

/**
 * Retry policy shared by every query: never retry a 401. The token is wrong or missing, so
 * retrying just delays showing the prompt that can actually fix it.
 */
const retry = (count: number, error: unknown) =>
  !(error instanceof UnauthorizedError) && count < 3;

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
  peerDns: (pk: string) => ["peerDns", pk] as const,
};

export const useStatus = () =>
  useQuery({
    queryKey: keys.status,
    queryFn: api.status,
    refetchInterval: 5000,
    retry,
  });

export const usePeers = () =>
  useQuery({ queryKey: keys.peers, queryFn: api.peers, refetchInterval: 5000 });

// Routing rules are a startup snapshot on the server (the live rule-set refresh swaps the
// kernel/DNS steering, not this view), so a slow poll is plenty — just enough to pick up a
// daemon restart with a changed config.
export const useRules = () =>
  useQuery({ queryKey: keys.rules, queryFn: api.rules, refetchInterval: 30000 });

export const useWgStats = () =>
  useQuery({ queryKey: keys.wgStats, queryFn: api.wgStats, refetchInterval: 3000 });

export const useConnections = () =>
  useQuery({
    queryKey: keys.connections,
    queryFn: api.connections,
    refetchInterval: 2000,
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
    retry,
  });

export const useControllerEvents = () =>
  useQuery({
    queryKey: keys.controllerEvents,
    queryFn: api.controllerEvents,
    refetchInterval: 5000,
    retry,
  });

// Counters and a byte total, not a live scope.
export const useEvidence = () =>
  useQuery({
    queryKey: keys.evidence,
    queryFn: api.evidence,
    refetchInterval: 10000,
    retry,
  });

// The build cannot change without a restart, which drops the connection anyway.
export const useVersion = () =>
  useQuery({
    queryKey: keys.version,
    queryFn: api.version,
    staleTime: Infinity,
    refetchInterval: false,
    retry,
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
export function usePeerMutation<Args extends unknown[]>(
  fn: (...args: Args) => Promise<unknown>,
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
