import { Card, Group, Skeleton, Text } from "@mantine/core";

/** A labelled figure. Shared by the dashboard and the System tab so the two cannot drift into
 *  looking like different products. */
export function Stat({
  label,
  value,
  hint,
  loading,
}: {
  label: string;
  value: string | number;
  hint?: string;
  loading?: boolean;
}) {
  return (
    <Card withBorder padding="md" radius="md">
      <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
        {label}
      </Text>
      {loading ? (
        <Skeleton height={26} width="60%" mt={6} />
      ) : (
        <Group gap={6} align="baseline" mt={4} wrap="nowrap">
          <Text size="xl" fw={700} style={{ lineHeight: 1.1 }}>
            {value}
          </Text>
          {hint && (
            <Text size="xs" c="dimmed">
              {hint}
            </Text>
          )}
        </Group>
      )}
    </Card>
  );
}
