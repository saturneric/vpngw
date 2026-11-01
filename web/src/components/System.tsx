import {
  Accordion,
  Alert,
  Badge,
  Card,
  Code,
  Group,
  SimpleGrid,
  Stack,
  Table,
  Text,
  Title,
} from "@mantine/core";
import {
  useConnections,
  useController,
  useControllerEvents,
  useEvidence,
  usePeers,
  useStatus,
  useTraffic,
  usePlan,
  useVersion,
  useWgStats,
} from "../lib/hooks";
import { bytes, isOnline } from "../lib/format";
import { Stat } from "./Stat";
import { ControllerCard } from "./system/ControllerCard";
import { ActorsCard } from "./system/ActorsCard";
import { EventsCard } from "./system/EventsCard";
import { EvidenceCard } from "./system/EvidenceCard";
import { isDisabled } from "../lib/api";

/** Marks are written as hex everywhere else the daemon prints them, so match that. */
function hex(n?: number): string {
  return n === undefined ? "—" : `0x${n.toString(16)}`;
}

function Compiled({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
        {label}
      </Text>
      {children}
    </div>
  );
}

/** The control-plane view: what the daemon is trying to enforce, what it observes, what its
 *  actors are doing, what happened recently, and whether any of it is being recorded. */
export function System() {
  const controller = useController();
  const events = useControllerEvents();
  const evidence = useEvidence();
  const status = useStatus();
  const version = useVersion();
  const peers = usePeers();
  const stats = useWgStats();
  const traffic = useTraffic();
  const connections = useConnections();
  const plan = usePlan();

  const running =
    controller.data && !isDisabled(controller.data) ? controller.data : null;

  const online = (stats.data ?? []).filter((s) => isOnline(s.last_handshake_secs)).length;
  const flows = connections.data ?? [];
  const byEgress = flows.reduce<Record<string, number>>((acc, c) => {
    const key = c.egress ?? "default";
    acc[key] = (acc[key] ?? 0) + 1;
    return acc;
  }, {});
  const packets = flows.reduce((n, c) => n + c.up_packets + c.down_packets, 0);
  const transferred = (traffic.data?.devices ?? []).reduce(
    (n, d) => n + d.up_total + d.down_total,
    0,
  );

  return (
    <Stack gap="lg">
      {/* Effective configuration: what the controller is currently trying to enforce. */}
      <Card withBorder radius="md" padding="md">
        <Title order={3} size="h5" mb="xs">
          Effective configuration
        </Title>
        <Text size="xs" c="dimmed" mb="sm">
          The desired state in force, after defaults and rule-set merging.
        </Text>
        <SimpleGrid cols={{ base: 2, sm: 4 }} spacing="md">
          <Stat
            label="Generation"
            value={running ? `g${running.desired_generation}` : "—"}
            hint={running ? `observed g${running.observed_generation}` : undefined}
            loading={controller.isLoading}
          />
          <Stat
            label="Default egress"
            value={status.data?.default_egress ?? "—"}
            hint={status.data?.uplink}
            loading={status.isLoading}
          />
          <Stat
            label="Device"
            value={status.data?.wg_interface ?? "—"}
            hint={status.data?.wg_address}
            loading={status.isLoading}
          />
          <Stat
            label="Resolver"
            value={status.data?.dns_listen ?? "—"}
            hint={`${status.data?.dns_upstreams?.length ?? 0} upstreams`}
            loading={status.isLoading}
          />
          <Stat
            label="Routing rules"
            value={status.data?.routing_rules ?? 0}
            hint={`${status.data?.direct_domains ?? 0} domains, ${
              status.data?.direct_cidrs ?? 0
            } CIDRs`}
            loading={status.isLoading}
          />
          <Stat
            label="Upstreams"
            value={status.data?.upstreams?.length ?? 0}
            hint={status.data?.upstreams?.map((u) => u.name).join(", ") || undefined}
            loading={status.isLoading}
          />
          <Stat
            label="Devices"
            value={`${status.data?.peers_enabled ?? 0}`}
            hint={`of ${peers.data?.length ?? 0} configured`}
            loading={status.isLoading}
          />
          <Stat
            label="Build"
            value={version.data?.version ?? "—"}
            hint={version.data?.git_sha?.slice(0, 8)}
            loading={version.isLoading}
          />
        </SimpleGrid>

        {/* The compiled half. None of these appear in config.yaml: fwmarks and routing table
            ids are allocated at runtime and persisted, and the steering order is derived. They
            are what an operator needs to correlate against `ip rule` and `nft list ruleset` —
            and nothing anyone else needs, so they start collapsed. */}
        <Accordion variant="contained" mt="lg">
          <Accordion.Item value="compiled">
            <Accordion.Control>
              <Text size="sm">Compiled detail — marks, tables, steering order</Text>
            </Accordion.Control>
            <Accordion.Panel>
              {plan.data?.plan ? (
                <>
                  <Group gap="lg" wrap="wrap" mb="xs">
                    <Compiled label="Kill switch">
                      <Badge
                        size="sm"
                        variant="light"
                        color={plan.data.plan.firewall?.killswitch ? "teal" : "gray"}
                      >
                        {plan.data.plan.firewall?.killswitch ? "armed" : "off"}
                      </Badge>
                    </Compiled>
                    <Compiled label="Uplink">
                      <Text size="sm" ff="monospace">
                        {plan.data.plan.firewall?.uplink ?? "—"}
                      </Text>
                    </Compiled>
                    <Compiled label="Direct mark">
                      <Text size="sm" ff="monospace">
                        {hex(plan.data.plan.firewall?.direct_mark)}
                      </Text>
                    </Compiled>
                    <Compiled label="Identity">
                      <Text size="sm" ff="monospace">
                        {plan.data.identity?.replace("sha256:", "").slice(0, 12) ?? "—"}
                      </Text>
                    </Compiled>
                  </Group>

                  {(plan.data.plan.upstreams?.length ?? 0) > 0 && (
                    <Table withTableBorder mb="xs">
                      <Table.Thead>
                        <Table.Tr>
                          <Table.Th>Upstream</Table.Th>
                          <Table.Th>Interface</Table.Th>
                          <Table.Th>fwmark</Table.Th>
                          <Table.Th>Table</Table.Th>
                        </Table.Tr>
                      </Table.Thead>
                      <Table.Tbody>
                        {plan.data.plan.upstreams!.map((u) => (
                          <Table.Tr key={u.name}>
                            <Table.Td>{u.name}</Table.Td>
                            <Table.Td>
                              <Code>{u.iface}</Code>
                            </Table.Td>
                            <Table.Td>
                              <Code>{hex(u.mark)}</Code>
                            </Table.Td>
                            <Table.Td>
                              <Code>{u.table}</Code>
                            </Table.Td>
                          </Table.Tr>
                        ))}
                      </Table.Tbody>
                    </Table>
                  )}

                  {(plan.data.plan.firewall?.steer_order?.length ?? 0) > 0 && (
                    <>
                      <Text size="xs" c="dimmed" tt="uppercase" fw={600} mt="sm" mb={4}>
                        Steering order
                      </Text>
                      <Group gap={4}>
                        {plan.data.plan.firewall!.steer_order!.map((set, i) => (
                          <Badge key={set} size="sm" variant="outline">
                            {i + 1}. {set}
                          </Badge>
                        ))}
                      </Group>
                      {/* Order is the policy here, and it is the reverse of the domain table's. */}
                      <Text size="xs" c="dimmed" mt={4}>
                        Every containing set fires; the last write decides, which is how a direct
                        carve-out beats an upstream one.
                      </Text>
                    </>
                  )}
                </>
              ) : (
                <Text size="xs" c="dimmed" mt="md">
                  {plan.data?.detail ??
                    "No compiled plan — fwmarks and routing table ids exist only once the kernel planes run."}
                </Text>
              )}
            </Accordion.Panel>
          </Accordion.Item>
        </Accordion>
      </Card>

      {controller.isError && (
        <Alert color="red" variant="light" title="Controller unreachable">
          {(controller.error as Error)?.message}
        </Alert>
      )}

      <ControllerCard controller={controller.data} loading={controller.isLoading} />
      <ActorsCard controller={controller.data} />

      {/* Statistics the dashboard does not already show; throughput over time is its chart. */}
      <Card withBorder radius="md" padding="md">
        <Title order={3} size="h5" mb="sm">
          Statistics
        </Title>
        <SimpleGrid cols={{ base: 2, sm: 3 }} spacing="md">
          <Stat
            label="Devices online"
            value={online}
            hint={`of ${peers.data?.length ?? 0}`}
          />
          <Stat label="Transferred" value={bytes(transferred)} hint="since interface up" />
          <Stat label="Active flows" value={flows.length} hint={`${packets} packets`} />
        </SimpleGrid>
        {Object.keys(byEgress).length > 0 && (
          <Group gap="xs" mt="md">
            <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
              Flows by egress
            </Text>
            {Object.entries(byEgress).map(([name, n]) => (
              <Badge
                key={name}
                variant="light"
                color={name === "direct" ? "orange" : "teal"}
                size="sm"
              >
                {name}: {n}
              </Badge>
            ))}
          </Group>
        )}
      </Card>

      <EventsCard events={events.data?.events} />
      <EvidenceCard evidence={evidence.data} />
    </Stack>
  );
}
