import { Alert, Badge, Card, Code, Group, SimpleGrid, Text, Title } from "@mantine/core";
import { IconAlertTriangle } from "@tabler/icons-react";
import type { EvidenceStatus } from "../../lib/api";
import { bytes } from "../../lib/format";

function duration(secs: number): string {
  if (secs < 60) return `${secs}s`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h`;
  return `${Math.floor(secs / 86400)}d`;
}

/** What the daemon is recording, and how bounded it is.
 *
 *  Every figure is read from the recorder's own counters rather than from the bundle's metadata
 *  file, which is written when a segment opens and describes it at t=0 until it is sealed. */
export function EvidenceCard({ evidence }: { evidence?: EvidenceStatus }) {
  if (!evidence) return null;

  if (evidence.phase === "disabled") {
    return (
      <Card withBorder radius="md" padding="md">
        <Group justify="space-between" mb="xs">
          <Title order={3} size="h5">
            Evidence
          </Title>
          <Badge color="gray" variant="light">
            disabled
          </Badge>
        </Group>
        <Text size="sm" c="dimmed">
          {evidence.detail ?? "Not recording."}
        </Text>
        <Text size="xs" c="dimmed" mt="xs">
          Enable with <Code>VPNGW_EVIDENCE_ROOT=/var/lib/vpngw/evidence</Code>.
        </Text>
      </Card>
    );
  }

  const degraded = evidence.phase === "degraded";

  return (
    <Card withBorder radius="md" padding="md">
      <Group justify="space-between" mb="sm">
        <Title order={3} size="h5">
          Evidence
        </Title>
        <Badge color={degraded ? "red" : "teal"} variant="light">
          {evidence.phase}
        </Badge>
      </Group>

      {degraded && (
        <Alert
          color="red"
          variant="light"
          icon={<IconAlertTriangle size={16} />}
          title="Recording stopped"
          mb="md"
        >
          <Text size="sm">{evidence.detail}</Text>
          {/* The most important sentence on this page: an evidence failure is not a gateway
              failure, and nobody should go looking for a network problem because of it. */}
          <Text size="sm" mt={4} fw={600}>
            The gateway is unaffected — only recording stopped.
          </Text>
        </Alert>
      )}

      {!degraded && (
        <SimpleGrid cols={{ base: 2, sm: 4 }} spacing="sm" mb="md">
          <Figure label="Events" value={evidence.events.toLocaleString()} />
          <Figure label="Segment size" value={bytes(evidence.bytes)} />
          <Figure label="Segment age" value={duration(evidence.age_secs)} />
          <Figure label="Rotations" value={String(evidence.rotations)} />
        </SimpleGrid>
      )}

      <Text size="xs" c="dimmed">
        Session <Code>{evidence.session_id?.slice(0, 12) ?? "—"}</Code> · segment{" "}
        {evidence.segment ?? "—"} · run <Code>{evidence.run_id?.slice(0, 12) ?? "—"}</Code>
      </Text>
      <Text size="xs" c="dimmed" mt={2}>
        {/* Labelled as the daemon's path: under Docker this is inside the container, not a
            directory the reader will find on their own machine. */}
        Writing to <Code>{evidence.dir ?? "—"}</Code> (path inside the daemon)
      </Text>
      <Text size="xs" c="dimmed" mt={2}>
        Rotates at {bytes(evidence.segment_byte_limit)} or{" "}
        {duration(evidence.segment_age_limit_secs)}; keeps up to{" "}
        {bytes(evidence.max_total_bytes)} across {evidence.keep_segments} segments — a retention
        target, not a filesystem quota.
      </Text>
      <Text size="xs" c="dimmed" mt="xs">
        A segment is verifiable once sealed: <Code>vpngw-test verify &lt;segment&gt;</Code>. The
        one being written is still in progress.
      </Text>
    </Card>
  );
}

function Figure({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
        {label}
      </Text>
      <Text size="lg" fw={700}>
        {value}
      </Text>
    </div>
  );
}
