import { Badge, Card, Group, Stack, Table, Text, Title } from "@mantine/core";
import { isDisabled, type Controller } from "../../lib/api";
import {
  ACTOR_ORDER,
  driftFor,
  health,
  unclassified,
  type Health,
} from "../../lib/actors";

const DOT: Record<Health, { color: string; label: string }> = {
  ok: { color: "teal", label: "ready" },
  bad: { color: "red", label: "drifting" },
  unknown: { color: "gray", label: "not observed" },
};

/** Per-subsystem state, in the fail-closed order the controller applies them.
 *
 *  Everything here is *derived*: the plane booleans are real kernel readings and the drift is the
 *  output of comparing the plan against them, but there is no separate per-actor probe. The
 *  section says so rather than implying a health check that does not exist. */
export function ActorsCard({ controller }: { controller?: Controller }) {
  const running = controller && !isDisabled(controller) ? controller : null;
  const planes = running?.planes ?? null;
  const observed = running?.last_observed_at ?? null;
  const drift = running?.drift ?? [];
  const stray = unclassified(drift);

  return (
    <Card withBorder radius="md" padding="md">
      <Title order={3} size="h5">
        Actors
      </Title>
      <Text size="xs" c="dimmed" mb="sm">
        Derived from the controller's last observation — the per-plane readings it published and
        the drift it found, attributed to the subsystem that owns each. There is no separate
        per-actor probe.
      </Text>

      <Table striped withTableBorder>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Actor</Table.Th>
            <Table.Th>State</Table.Th>
            <Table.Th>Observed</Table.Th>
            <Table.Th>Drift</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {ACTOR_ORDER.map((spec) => {
            const mine = driftFor(drift, spec.id);
            // Before any observation exists, or with no kernel managed, nothing is green.
            const state: Health =
              !running || observed === null
                ? "unknown"
                : health(spec, planes, mine, running.failed.length);
            const dot = DOT[state];
            return (
              <Table.Tr key={spec.id}>
                <Table.Td>
                  <Text size="sm" fw={600}>
                    {spec.label}
                  </Text>
                  <Text size="xs" c="dimmed">
                    {spec.why}
                  </Text>
                </Table.Td>
                <Table.Td>
                  <Badge size="sm" variant="dot" color={dot.color}>
                    {dot.label}
                  </Badge>
                </Table.Td>
                <Table.Td>
                  <Text size="xs" c="dimmed">
                    {spec.plane === null
                      ? "—"
                      : planes
                        ? planes[spec.plane]
                          ? "present"
                          : "absent"
                        : "—"}
                  </Text>
                </Table.Td>
                <Table.Td>
                  {mine.length === 0 ? (
                    <Text size="xs" c="dimmed">
                      none
                    </Text>
                  ) : (
                    <Stack gap={2}>
                      {mine.slice(0, 4).map((d, i) => (
                        <Text key={i} size="xs">
                          {d.kind}
                        </Text>
                      ))}
                      {mine.length > 4 && (
                        <Text size="xs" c="dimmed">
                          …and {mine.length - 4} more
                        </Text>
                      )}
                    </Stack>
                  )}
                </Table.Td>
              </Table.Tr>
            );
          })}
        </Table.Tbody>
      </Table>

      {stray.length > 0 && (
        // A daemon newer than this UI can report a subsystem it has no row for. Showing it as
        // unclassified beats dropping it, which would make new drift invisible exactly when
        // somebody is trying to work out what changed.
        <Group mt="sm" gap="xs">
          <Badge color="orange" variant="light" size="sm">
            unclassified
          </Badge>
          <Text size="xs" c="dimmed">
            {stray.length} drift item(s) from a subsystem this interface does not know:{" "}
            {[...new Set(stray.map((d) => d.subsystem))].join(", ")}
          </Text>
        </Group>
      )}
    </Card>
  );
}
