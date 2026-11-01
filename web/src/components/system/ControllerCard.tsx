import { useState } from "react";
import {
  Accordion,
  Alert,
  Anchor,
  Badge,
  Card,
  Group,
  Skeleton,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { IconAlertTriangle } from "@tabler/icons-react";
import { isDisabled, type Controller, type Drift } from "../../lib/api";
import { duration, since } from "../../lib/format";

export function phaseColor(phase: string): string {
  switch (phase) {
    case "converged":
      return "teal";
    case "reconciling":
      return "yellow";
    case "degraded":
      return "red";
    default:
      return "gray";
  }
}

/** Drift detail is prose for most variants and a list for FirewallUnknownObjects. */
function detailText(d: Drift): string {
  if (Array.isArray(d.detail)) return d.detail.join(", ");
  return d.detail ?? "";
}

// Unknown objects can run long; a filtered view that lies about totals is worse than a cap that
// says what it is doing.
const RENDER_CAP = 200;

export function ControllerCard({
  controller,
  loading,
}: {
  controller?: Controller;
  loading?: boolean;
}) {
  if (loading || !controller) {
    return (
      <Card withBorder radius="md" padding="md">
        <Skeleton height={120} />
      </Card>
    );
  }

  if (isDisabled(controller)) {
    return (
      <Card withBorder radius="md" padding="md">
        <Group justify="space-between" mb="xs">
          <Title order={3} size="h5">
            Controller
          </Title>
          <Badge color="gray" variant="light">
            disabled
          </Badge>
        </Group>
        <Text size="sm" c="dimmed">
          {controller.detail}
        </Text>
      </Card>
    );
  }

  const c = controller;
  const converged = c.observed_generation === c.desired_generation;
  const behind = c.desired_generation - c.observed_generation;

  return (
    <Card withBorder radius="md" padding="md">
      <Group justify="space-between" mb="sm">
        <Title order={3} size="h5">
          Controller
        </Title>
        <Badge color={phaseColor(c.phase)} variant="light">
          {c.phase}
        </Badge>
      </Group>

      <Group gap="xl" mb="md" wrap="wrap">
        <Stat label="Generation">
          <Text size="sm" ff="monospace">
            desired g{c.desired_generation} → observed g{c.observed_generation}
          </Text>
          <Text size="xs" c={converged ? "teal" : "yellow"}>
            {converged ? "converged" : `behind by ${behind}`}
          </Text>
        </Stat>
        <Stat label="Last observation">
          <Text size="sm">
            {c.last_observed_at ? since(c.last_observed_at) : "not yet observed"}
          </Text>
        </Stat>
        <Stat label="Last pass">
          <Text size="sm">
            #{c.pass}
            {c.last_pass_ms !== null ? ` · ${c.last_pass_ms} ms` : ""}
          </Text>
          <Text size="xs" c="dimmed">
            {c.last_converged_at
              ? `converged ${since(c.last_converged_at)}`
              : "never converged"}
          </Text>
        </Stat>
        {c.consecutive_non_converged_passes > 0 && (
          <Stat label="Non-converged passes">
            <Text size="sm" c="yellow">
              {c.consecutive_non_converged_passes} in a row
            </Text>
          </Stat>
        )}
      </Group>

      {c.failed.length > 0 && (
        <Alert
          color="red"
          variant="light"
          icon={<IconAlertTriangle size={16} />}
          title="Actions that failed on the last pass"
          mb="md"
        >
          <Stack gap={2}>
            {c.failed.map((f, i) => (
              <Text key={i} size="xs" ff="monospace">
                {f}
              </Text>
            ))}
          </Stack>
        </Alert>
      )}

      {c.upstreams.length > 0 && (
        <>
          <Text size="xs" c="dimmed" tt="uppercase" fw={600} mb={4}>
            Upstreams
          </Text>
          <Table striped withTableBorder mb="md">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Structure</Table.Th>
                <Table.Th>Handshake</Table.Th>
                <Table.Th>Evidence</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {c.upstreams.map((u) => (
                <Table.Tr key={u.name}>
                  <Table.Td>{u.name}</Table.Td>
                  <Table.Td>
                    <Badge
                      size="sm"
                      variant="light"
                      color={u.structural_ok ? (u.suspect ? "yellow" : "teal") : "red"}
                    >
                      {u.structural_ok ? (u.suspect ? "suspect" : "ok") : "incomplete"}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    {u.last_handshake_age_secs === null
                      ? "—"
                      : `${duration(u.last_handshake_age_secs)} ago`}
                  </Table.Td>
                  {/* Verbatim. The field exists so a red verdict explains itself; showing the
                      verdict without its reason repeats the mistake it was added to fix. */}
                  <Table.Td>
                    <Text size="xs" c="dimmed">
                      {u.evidence}
                    </Text>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </>
      )}

      {c.drift.length > 0 && (
        <Accordion variant="contained">
          <Accordion.Item value="drift">
            <Accordion.Control>
              <Text size="sm">
                {c.drift.length} outstanding drift item
                {c.drift.length === 1 ? "" : "s"}
              </Text>
            </Accordion.Control>
            <Accordion.Panel>
              <DriftList drift={c.drift} />
            </Accordion.Panel>
          </Accordion.Item>
        </Accordion>
      )}
    </Card>
  );
}

/** Outstanding drift, searchable, capped until asked for the rest. */
function DriftList({ drift }: { drift: Drift[] }) {
  const [query, setQuery] = useState("");
  const [all, setAll] = useState(false);
  const q = query.trim().toLowerCase();
  const matched = q
    ? drift.filter((d) =>
        `${d.subsystem} ${d.kind} ${detailText(d)}`.toLowerCase().includes(q),
      )
    : drift;
  const shown = all ? matched : matched.slice(0, RENDER_CAP);
  return (
    <Stack gap={4}>
      {drift.length > 10 && (
        <TextInput
          size="xs"
          mb={4}
          placeholder="Filter by subsystem, kind or detail…"
          aria-label="Filter drift"
          value={query}
          onChange={(e) => setQuery(e.currentTarget.value)}
        />
      )}
      {shown.map((d, i) => (
        <Group key={i} gap="xs" wrap="nowrap" align="baseline">
          <Badge size="xs" variant="outline">
            {d.subsystem}
          </Badge>
          <Text size="xs" fw={600}>
            {d.kind}
          </Text>
          <Text size="xs" c="dimmed">
            {detailText(d)}
          </Text>
        </Group>
      ))}
      {matched.length > shown.length && (
        <Group gap="xs">
          <Text size="xs" c="dimmed">
            …and {matched.length - shown.length} more
          </Text>
          <Anchor size="xs" component="button" type="button" onClick={() => setAll(true)}>
            show all
          </Anchor>
        </Group>
      )}
      {q && matched.length === 0 && (
        <Text size="xs" c="dimmed">
          Nothing matches.
        </Text>
      )}
    </Stack>
  );
}

function Stat({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
        {label}
      </Text>
      {children}
    </div>
  );
}
