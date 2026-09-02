import { SimpleGrid } from "@mantine/core";
import { Stat } from "./Stat";
import { useController, usePeers, useStatus, useTraffic, useWgStats } from "../lib/hooks";
import { duration, isOnline, rate } from "../lib/format";
import { isDisabled, type Controller } from "../lib/api";

/** What the controller says about the tunnel traffic leaves by, in a few words.
 *
 *  The egress name on its own is a configuration fact — it says where traffic is *meant* to go,
 *  and stays exactly the same while the tunnel it names carries nothing. The daemon already
 *  distinguishes the two: `structural_ok` is whether the interface, keys and peer are as planned,
 *  and `suspect` is whether anything has come back through it lately. */
function egressHint(
  controller: Controller | undefined,
  egress: string | undefined,
  uplink: string | undefined,
): string | undefined {
  if (!egress) return undefined;
  if (egress === "direct") return uplink ? `via ${uplink}` : undefined;
  if (!controller) return undefined;
  if (isDisabled(controller)) return "not managed";
  const up = controller.upstreams.find((u) => u.name === egress);
  if (!up) return "no tunnel of that name";
  if (!up.structural_ok) return "tunnel not established";
  if (up.suspect) return "no traffic returning";
  return up.last_handshake_age_secs === null
    ? "up"
    : `handshake ${duration(up.last_handshake_age_secs)} ago`;
}

/** The controller's verdict as a short label. Never "healthy": converged means the kernel
 *  matches the plan, which is a narrower claim, and the phase can be one this build predates. */
function policy(controller: Controller | undefined): [string, string | undefined] {
  if (!controller) return ["—", undefined];
  if (isDisabled(controller)) return ["no kernel", "nothing is programmed"];
  const gens =
    controller.desired_generation === controller.observed_generation
      ? `g${controller.desired_generation}`
      : `g${controller.desired_generation} → g${controller.observed_generation}`;
  // The phase is shown as the daemon words it, including a value this build predates: widening
  // to `string` is deliberate, so a newer phase reaches the operator instead of falling into a
  // branch that quietly reports something else.
  const phase: string = controller.phase;
  return [phase, gens];
}

/** At-a-glance dashboard: is the policy in force, are devices connected, what's flowing. */
export function Overview() {
  const { data: status, isLoading } = useStatus();
  const { data: peers } = usePeers();
  const { data: stats } = useWgStats();
  const { data: traffic } = useTraffic();
  const controller = useController();

  const online = (stats ?? []).filter((s) => isOnline(s.last_handshake_secs)).length;
  const total = peers?.length ?? status?.peers_total ?? 0;
  const [phase, gens] = policy(controller.data);

  return (
    <SimpleGrid cols={{ base: 2, sm: 3, lg: 5 }} spacing="md">
      {/* First, because it is the only figure here that says whether the rest means anything:
          throughput keeps moving through a policy the kernel never adopted. */}
      <Stat
        label="Policy"
        value={controller.isError ? "unreachable" : phase}
        hint={controller.isError ? undefined : gens}
        loading={controller.isLoading}
      />
      <Stat
        label="Default egress"
        value={status?.default_egress ?? "—"}
        hint={egressHint(controller.data, status?.default_egress, status?.uplink)}
        loading={isLoading}
      />
      <Stat
        label="Devices online"
        value={online}
        hint={`of ${total}`}
        loading={isLoading}
      />
      <Stat
        label="Download"
        value={rate(traffic?.down_bps ?? 0)}
        loading={isLoading}
      />
      <Stat
        label="Upload"
        value={rate(traffic?.up_bps ?? 0)}
        loading={isLoading}
      />
    </SimpleGrid>
  );
}
