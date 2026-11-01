import { useState } from "react";
import {
  Badge,
  Card,
  Group,
  SegmentedControl,
  SimpleGrid,
  Stack,
  Text,
  Title,
  Tooltip,
} from "@mantine/core";
import { Stat } from "./Stat";
import { TrafficChart } from "./TrafficChart";
import {
  useController,
  usePeers,
  useStatus,
  useTrafficHistory,
  useWgStats,
} from "../lib/hooks";
import { duration, isOnline } from "../lib/format";
import { isDisabled, type Controller, type TrafficWindow } from "../lib/api";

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

/** The controller's verdict in plain words, with the generation numbers kept as the hint for
 *  anyone who wants them. Never "healthy": converged means the kernel matches the plan, which is
 *  a narrower claim — and a phase this build predates is shown as the daemon words it rather than
 *  folded into one of the known ones. */
function policy(controller: Controller | undefined): [string, string | undefined] {
  if (!controller) return ["—", undefined];
  if (isDisabled(controller)) return ["Not managed", "no kernel state"];
  const gens =
    controller.desired_generation === controller.observed_generation
      ? `g${controller.desired_generation}`
      : `g${controller.desired_generation} → g${controller.observed_generation}`;
  const phase: string = controller.phase;
  const drift = controller.drift.length;
  switch (phase) {
    case "converged":
      return ["Up to date", gens];
    case "reconciling":
      return ["Applying…", gens];
    case "degraded":
      return ["Problem", drift > 0 ? `${drift} issue${drift === 1 ? "" : "s"}` : gens];
    default:
      return [phase, gens];
  }
}

/** Each tunnel at a glance: where it points and whether anything is coming back through it. */
function Upstreams() {
  const { data: status } = useStatus();
  const controller = useController();
  const list = status?.upstreams ?? [];
  if (list.length === 0) return null;
  const health = (name: string) =>
    controller.data && !isDisabled(controller.data)
      ? controller.data.upstreams.find((u) => u.name === name)
      : undefined;

  return (
    <Card withBorder radius="md" padding="md">
      <Title order={2} size="h5" mb="xs">
        Upstreams
      </Title>
      <Stack gap={6}>
        {list.map((u) => {
          const h = health(u.name);
          const [color, label] = !h
            ? ["gray", "unknown"]
            : !h.structural_ok
              ? ["red", "down"]
              : h.suspect
                ? ["yellow", "no traffic returning"]
                : ["teal", "up"];
          return (
            <Group key={u.name} justify="space-between" wrap="nowrap" gap="xs">
              <Group gap="xs" wrap="nowrap" style={{ minWidth: 0 }}>
                <Badge variant="dot" color={color} size="sm">
                  {u.name}
                </Badge>
                <Text size="xs" c="dimmed" ff="monospace" truncate>
                  {u.endpoint}
                </Text>
              </Group>
              <Tooltip label={h?.evidence ?? "no controller data"} multiline w={280}>
                <Text size="xs" c="dimmed" style={{ whiteSpace: "nowrap" }}>
                  {label}
                  {h?.last_handshake_age_secs != null
                    ? ` · ${duration(h.last_handshake_age_secs)} ago`
                    : ""}
                </Text>
              </Tooltip>
            </Group>
          );
        })}
      </Stack>
    </Card>
  );
}

/** Throughput over time — the figure the header pill shows, with its recent past. */
function Traffic() {
  const [win, setWin] = useState<TrafficWindow>("10m");
  const { data } = useTrafficHistory(win);
  return (
    <Card withBorder radius="md" padding="md">
      <Group justify="space-between" mb="xs">
        <Title order={2} size="h5">
          Traffic
        </Title>
        <SegmentedControl
          size="xs"
          value={win}
          onChange={(v) => setWin(v as TrafficWindow)}
          data={[
            { value: "10m", label: "10 min" },
            { value: "1h", label: "1 h" },
            { value: "24h", label: "24 h" },
          ]}
        />
      </Group>
      <TrafficChart
        ts={data?.ts ?? []}
        up={data?.up ?? []}
        down={data?.down ?? []}
        step={data?.step ?? 1}
      />
    </Card>
  );
}

/** At-a-glance dashboard: is the policy in force, are devices connected, what's flowing. */
export function Overview() {
  const { data: status, isLoading } = useStatus();
  const { data: peers } = usePeers();
  const { data: stats } = useWgStats();
  const controller = useController();

  const online = (stats ?? []).filter((s) => isOnline(s.last_handshake_secs)).length;
  const total = peers?.length ?? status?.peers_total ?? 0;
  const [phase, gens] = policy(controller.data);

  return (
    <Stack gap="md">
      <SimpleGrid cols={{ base: 2, sm: 3 }} spacing="md">
        {/* First, because it is the only figure here that says whether the rest means anything:
            throughput keeps moving through a policy the kernel never adopted. */}
        <Stat
          label="Policy"
          value={controller.isError ? "Unreachable" : phase}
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
      </SimpleGrid>
      <Traffic />
      <Upstreams />
    </Stack>
  );
}
