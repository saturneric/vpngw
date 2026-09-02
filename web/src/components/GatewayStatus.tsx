import { Alert, Anchor, Code, List, Stack, Text } from "@mantine/core";
import {
  IconAlertTriangle,
  IconCircleOff,
  IconPlugConnectedX,
  IconRecordMailOff,
} from "@tabler/icons-react";
import { isDisabled, type ControllerRunning } from "../lib/api";
import { useController, useEvidence } from "../lib/hooks";
import { ACTOR_ORDER, driftFor, unclassified } from "../lib/actors";
import { since } from "../lib/format";

/**
 * What the dashboard needs to say out loud.
 *
 * The throughput figures beside it come from the data plane and keep moving whether or not the
 * policy is the one that was asked for: a gateway with a stale firewall, an upstream that
 * authenticates nobody, or drift nothing is repairing all look exactly like a healthy one from
 * the traffic counters alone. The header badge carries the same verdict, but a dot is not where
 * an operator finds out *what* is wrong.
 *
 * So this renders nothing at all when there is nothing to say. Every notice states the condition,
 * the daemon's own evidence for it, and where the detail lives — never a colour without a reason.
 */

interface Notice {
  key: string;
  color: string;
  icon: React.ReactNode;
  title: string;
  body: React.ReactNode;
}

/** Drift, grouped by the actor the daemon itself attributed it to. */
function driftSummary(c: ControllerRunning): string {
  const parts = ACTOR_ORDER.map((a) => {
    const n = driftFor(c.drift, a.id).length;
    return n > 0 ? `${a.label.toLowerCase()} ${n}` : null;
  }).filter(Boolean) as string[];
  // A subsystem this build has no row for is counted rather than dropped: a newer daemon
  // introducing one must not make its drift disappear from the summary.
  const rest = unclassified(c.drift).length;
  if (rest > 0) parts.push(`other ${rest}`);
  return parts.join(", ");
}

function notices(
  controller: ReturnType<typeof useController>,
  evidence: ReturnType<typeof useEvidence>,
): Notice[] {
  const out: Notice[] = [];

  if (controller.isError) {
    out.push({
      key: "unreachable",
      color: "red",
      icon: <IconPlugConnectedX size={16} />,
      title: "Control plane unreachable",
      body: (
        <Text size="sm">
          The daemon is not answering <Code>/api/controller</Code>, so nothing below can be
          confirmed against the kernel. {(controller.error as Error)?.message}
        </Text>
      ),
    });
  }

  const c = controller.data;

  if (c && isDisabled(c)) {
    out.push({
      key: "disabled",
      color: "gray",
      icon: <IconCircleOff size={16} />,
      title: "No kernel state is managed",
      body: (
        <Text size="sm">
          {c.detail} Nothing on this page describes a firewall, a route or a tunnel that exists
          — the figures are the daemon's own, not the kernel's.
        </Text>
      ),
    });
  }

  if (c && !isDisabled(c)) {
    if (c.phase === "degraded") {
      out.push({
        key: "degraded",
        color: "red",
        icon: <IconAlertTriangle size={16} />,
        title: "The kernel does not match the policy",
        body: (
          <Stack gap={4}>
            <Text size="sm">
              Actions failed on the last pass, so the desired state is not in force. Client
              traffic is not leaking — the kill switch holds whether or not a pass completes —
              but a carve-out may not be taking the egress it was configured for.
            </Text>
            {c.failed.length > 0 && (
              <List size="sm" spacing={2}>
                {c.failed.slice(0, 4).map((f) => (
                  <List.Item key={f}>{f}</List.Item>
                ))}
              </List>
            )}
          </Stack>
        ),
      });
    } else if (c.drift.length > 0) {
      out.push({
        key: "drift",
        color: "yellow",
        icon: <IconAlertTriangle size={16} />,
        title: `${c.drift.length} difference${c.drift.length === 1 ? "" : "s"} from the plan`,
        body: (
          <Text size="sm">
            {driftSummary(c)}. The controller repairs drift on the next pass; a count that
            persists across passes is one it cannot fix on its own.
          </Text>
        ),
      });
    }

    // Repeated non-convergence is a different fact from momentary drift: the controller has run
    // and finished several times without reaching its desired state.
    if (c.consecutive_non_converged_passes >= 3) {
      out.push({
        key: "stuck",
        color: "orange",
        icon: <IconAlertTriangle size={16} />,
        title: `Not converged for ${c.consecutive_non_converged_passes} passes`,
        body: (
          <Text size="sm">
            Generation g{c.desired_generation} was accepted; the kernel last matched g
            {c.observed_generation}.
          </Text>
        ),
      });
    }

    const suspect = c.upstreams.filter((u) => u.suspect || !u.structural_ok);
    if (suspect.length > 0) {
      out.push({
        key: "upstreams",
        color: "orange",
        icon: <IconAlertTriangle size={16} />,
        title: `${suspect.length} upstream tunnel${
          suspect.length === 1 ? "" : "s"
        } not carrying traffic`,
        body: (
          <List size="sm" spacing={2}>
            {suspect.map((u) => (
              <List.Item key={u.name}>
                <b>{u.name}</b> — {u.evidence}
              </List.Item>
            ))}
          </List>
        ),
      });
    }
  }

  // Recording is not the gateway. A degraded recorder is worth surfacing — the record of this
  // period will not verify — but it must never be presented as an outage, and it deliberately
  // does not make /api/health answer 503.
  const e = evidence.data;
  if (e && e.phase === "degraded") {
    out.push({
      key: "evidence",
      color: "yellow",
      icon: <IconRecordMailOff size={16} />,
      title: "Evidence recording stopped",
      body: (
        <Text size="sm">
          {e.detail ?? "The recorder latched degraded."} The gateway itself is unaffected and
          keeps reconciling — but this segment will seal unverifiable, so it can never be read
          back as a clean run.
          {e.degraded_since ? ` Degraded ${since(e.degraded_since)}.` : ""}
        </Text>
      ),
    });
  }

  return out;
}

export function GatewayStatus({ onShowSystem }: { onShowSystem?: () => void }) {
  const controller = useController();
  const evidence = useEvidence();
  const list = notices(controller, evidence);
  if (list.length === 0) return null;

  return (
    <Stack gap="xs">
      {list.map((n) => (
        <Alert key={n.key} color={n.color} variant="light" icon={n.icon} title={n.title}>
          <Stack gap={4}>
            {n.body}
            {onShowSystem && (
              <Text size="xs" c="dimmed">
                Detail on the{" "}
                <Anchor size="xs" component="button" type="button" onClick={onShowSystem}>
                  System
                </Anchor>{" "}
                tab.
              </Text>
            )}
          </Stack>
        </Alert>
      ))}
    </Stack>
  );
}
