import { useMemo, useState } from "react";
import { Badge, Card, Group, ScrollArea, Select, Table, Text, Title } from "@mantine/core";
import type { ControllerEvent, EventResult } from "../../lib/api";
import { clock } from "../../lib/format";

const COLOR: Record<EventResult, string> = {
  started: "blue",
  succeeded: "teal",
  failed: "red",
  skipped: "gray",
  info: "gray",
  warning: "yellow",
};

/** Recent controller activity: what changed and why.
 *
 *  Independent of evidence recording — this keeps working when recording is off or has degraded,
 *  because losing the ability to write a bundle should not also cost the operator their view of
 *  the control loop. */
export function EventsCard({ events }: { events?: ControllerEvent[] }) {
  const [result, setResult] = useState<string | null>(null);
  const [actor, setActor] = useState<string | null>(null);
  const all = events ?? [];
  const actors = useMemo(
    () => [...new Set(all.map((e) => e.actor).filter((a): a is string => !!a))].sort(),
    [all],
  );
  const rows = all
    .filter((e) => (!result || e.result === result) && (!actor || e.actor === actor))
    .reverse();
  return (
    <Card withBorder radius="md" padding="md">
      <Group justify="space-between" wrap="wrap" gap="xs">
        <Title order={3} size="h5">
          Recent controller events
        </Title>
        <Group gap="xs">
          <Select
            size="xs"
            placeholder="Any result"
            aria-label="Filter events by result"
            clearable
            data={Object.keys(COLOR)}
            value={result}
            onChange={setResult}
            w={130}
          />
          <Select
            size="xs"
            placeholder="Any actor"
            aria-label="Filter events by actor"
            clearable
            data={actors}
            value={actor}
            onChange={setActor}
            w={130}
          />
        </Group>
      </Group>
      <Text size="xs" c="dimmed" mb="sm">
        A bounded in-memory ring, newest first. Cleared on restart — the durable record is the
        evidence bundle.
      </Text>
      {rows.length === 0 ? (
        <Text size="sm" c="dimmed">
          {all.length === 0 ? "Nothing yet." : "No events match those filters."}
        </Text>
      ) : (
        <ScrollArea.Autosize mah={360}>
          <Table striped highlightOnHover>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Time</Table.Th>
                <Table.Th>Actor</Table.Th>
                <Table.Th>Event</Table.Th>
                <Table.Th>Detail</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {rows.map((e) => (
                <Table.Tr key={e.seq}>
                  <Table.Td>
                    <Text size="xs" ff="monospace">
                      {clock(e.timestamp)}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs">{e.actor ?? "—"}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Badge size="xs" variant="light" color={COLOR[e.result] ?? "gray"}>
                      {e.action ?? e.kind}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs" c="dimmed">
                      {e.reason}
                      {e.detail ? ` — ${e.detail}` : ""}
                    </Text>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </ScrollArea.Autosize>
      )}
    </Card>
  );
}
