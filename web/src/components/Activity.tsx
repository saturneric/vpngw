import { useMemo, useRef, useState } from "react";
import {
  Badge,
  Card,
  Group,
  Pagination,
  Skeleton,
  Table,
  Text,
  TextInput,
  Title,
  UnstyledButton,
  Anchor,
  Select,
} from "@mantine/core";
import {
  IconArrowDown,
  IconArrowUp,
  IconSearch,
  IconSelector,
  IconLock,
  IconWorld,
} from "@tabler/icons-react";
import { useInViewport } from "@mantine/hooks";
import { useConnections } from "../lib/hooks";
import { href } from "../lib/route";
import type { Connection } from "../lib/api";
import { bytes, rate } from "../lib/format";

const PAGE_SIZE = 25;

/** A connection augmented with a client-computed live throughput (bytes/sec). */
type ConnWithRate = Connection & { up_bps: number; down_bps: number };

function destination(c: Connection): string {
  const target = c.host ?? c.dst_ip;
  return `${target}:${c.dst_port}`;
}

function deviceLabel(c: Connection): string {
  return c.device?.name ?? c.src_ip;
}

/** Stable-ish identity for a flow, used to diff byte counters across polls. */
function connKey(c: Connection): string {
  return `${c.proto}-${c.src_ip}-${c.src_port}-${c.dst_ip}-${c.dst_port}`;
}

/** Sortable columns and how to extract a comparable value from a connection. */
type SortKey =
  | "device"
  | "source"
  | "destination"
  | "egress"
  | "proto"
  | "state"
  | "up"
  | "down"
  | "up_rate"
  | "down_rate";

const ACCESSORS: Record<SortKey, (c: ConnWithRate) => string | number> = {
  device: (c) => deviceLabel(c).toLowerCase(),
  source: (c) => c.src_ip,
  destination: (c) => destination(c).toLowerCase(),
  egress: (c) => c.egress ?? "",
  proto: (c) => c.proto,
  state: (c) => c.state ?? "",
  up: (c) => c.up_bytes,
  down: (c) => c.down_bytes,
  up_rate: (c) => c.up_bps,
  down_rate: (c) => c.down_bps,
};

/** Byte columns default to descending (biggest first); text columns ascending. */
const DESC_BY_DEFAULT: Set<SortKey> = new Set([
  "up",
  "down",
  "up_rate",
  "down_rate",
]);

/** Per-connection egress badge. Direct (no VPN) is visually distinct from a tunnel. */
function EgressBadge({ egress }: { egress: string | null }) {
  if (!egress) {
    return (
      <Text size="xs" c="dimmed">
        —
      </Text>
    );
  }
  const direct = egress === "direct";
  return (
    // An icon as well as a colour, so the distinction survives colour blindness.
    <Badge
      variant="light"
      color={direct ? "orange" : "teal"}
      size="sm"
      leftSection={direct ? <IconWorld size={11} /> : <IconLock size={11} />}
    >
      {egress}
    </Badge>
  );
}

/** Clickable header cell that toggles/indicates sort for its column. */
function Th({
  label,
  sortKey,
  active,
  desc,
  onSort,
  align = "left",
  ...rest
}: {
  label: string;
  sortKey: SortKey;
  active: boolean;
  desc: boolean;
  onSort: (key: SortKey) => void;
  align?: "left" | "right";
} & React.ComponentProps<typeof Table.Th>) {
  const Icon = !active ? IconSelector : desc ? IconArrowDown : IconArrowUp;
  return (
    <Table.Th
      aria-sort={!active ? "none" : desc ? "descending" : "ascending"}
      {...rest}
    >
      <UnstyledButton
        onClick={() => onSort(sortKey)}
        w="100%"
        style={{ cursor: "pointer" }}
      >
        <Group
          gap={4}
          wrap="nowrap"
          justify={align === "right" ? "flex-end" : "flex-start"}
        >
          <Text size="sm" fw={600} c={active ? undefined : "dimmed"}>
            {label}
          </Text>
          <Icon size={14} opacity={active ? 1 : 0.5} />
        </Group>
      </UnstyledButton>
    </Table.Th>
  );
}

export function Activity() {
  const { ref: viewRef, inViewport } = useInViewport();
  const [device, setDevice] = useState<string | null>(null);
  const [egress, setEgress] = useState<string | null>(null);
  const { data, isLoading, dataUpdatedAt } = useConnections(inViewport);
  const [sortKey, setSortKey] = useState<SortKey>("up_rate");
  const [desc, setDesc] = useState(true);
  const [page, setPage] = useState(1);
  const [query, setQuery] = useState("");

  // Previous poll's byte counters, keyed by flow, so we can derive a live rate.
  const prevRef = useRef<{
    ts: number;
    map: Map<string, { up: number; down: number }>;
  } | null>(null);

  const onSort = (key: SortKey) => {
    if (key === sortKey) {
      setDesc((d) => !d);
    } else {
      setSortKey(key);
      setDesc(DESC_BY_DEFAULT.has(key));
    }
    setPage(1);
  };

  // Augment each connection with a throughput derived from the byte-counter
  // delta since the last fetch. The backend only reports cumulative totals, so
  // the "live" rate is computed here against the previous poll.
  const withRates = useMemo<ConnWithRate[]>(() => {
    const list = data ?? [];
    const prev = prevRef.current;
    const dt = prev ? (dataUpdatedAt - prev.ts) / 1000 : 0;
    const nextMap = new Map<string, { up: number; down: number }>();
    const out = list.map((c) => {
      const key = connKey(c);
      nextMap.set(key, { up: c.up_bytes, down: c.down_bytes });
      const p = prev?.map.get(key);
      let up_bps = 0;
      let down_bps = 0;
      if (p && dt > 0) {
        up_bps = Math.max(0, (c.up_bytes - p.up) / dt);
        down_bps = Math.max(0, (c.down_bytes - p.down) / dt);
      }
      return { ...c, up_bps, down_bps };
    });
    prevRef.current = { ts: dataUpdatedAt, map: nextMap };
    return out;
  }, [data, dataUpdatedAt]);

  const devices = useMemo(
    () => [...new Set(withRates.map(deviceLabel))].sort(),
    [withRates],
  );
  const egresses = useMemo(
    () => [...new Set(withRates.map((c) => c.egress).filter((e): e is string => !!e))].sort(),
    [withRates],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const scoped = withRates.filter(
      (c) =>
        (!device || deviceLabel(c) === device) && (!egress || c.egress === egress),
    );
    if (!q) return scoped;
    return scoped.filter(
      (c) =>
        deviceLabel(c).toLowerCase().includes(q) ||
        c.src_ip.toLowerCase().includes(q) ||
        destination(c).toLowerCase().includes(q) ||
        (c.egress ?? "").toLowerCase().includes(q) ||
        c.proto.toLowerCase().includes(q) ||
        (c.state ?? "").toLowerCase().includes(q),
    );
  }, [withRates, query, device, egress]);

  const rows = useMemo(() => {
    const accessor = ACCESSORS[sortKey];
    return [...filtered].sort((a, b) => {
      const av = accessor(a);
      const bv = accessor(b);
      let cmp: number;
      if (typeof av === "number" && typeof bv === "number") {
        cmp = av - bv;
      } else {
        cmp = String(av).localeCompare(String(bv));
      }
      return desc ? -cmp : cmp;
    });
  }, [filtered, sortKey, desc]);

  const totalPages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const start = (safePage - 1) * PAGE_SIZE;
  const pageRows = rows.slice(start, start + PAGE_SIZE);

  const thProps = (key: SortKey) => ({
    sortKey: key,
    active: sortKey === key,
    desc,
    onSort,
  });

  return (
    <Card withBorder padding="lg" radius="md" ref={viewRef}>
      <Group justify="space-between" mb="md">
        <Title order={2} size="h4">
          Live connections
        </Title>
        {data && (
          <Badge variant="light" color="gray">
            {query.trim() || device || egress ? `${rows.length} / ${data.length}` : data.length}{" "}
            active
          </Badge>
        )}
      </Group>

      <Group gap="sm" mb="md" wrap="wrap">
        <TextInput
          placeholder="Filter by device, IP, host, egress, proto, state…"
          aria-label="Filter connections"
          leftSection={<IconSearch size={16} />}
          value={query}
          onChange={(e) => {
            setQuery(e.currentTarget.value);
            setPage(1);
          }}
          style={{ flex: 1, minWidth: 200 }}
        />
        <Select
          placeholder="Any device"
          aria-label="Filter by device"
          clearable
          searchable
          data={devices}
          value={device}
          onChange={(v) => {
            setDevice(v);
            setPage(1);
          }}
          w={160}
        />
        <Select
          placeholder="Any egress"
          aria-label="Filter by egress"
          clearable
          data={egresses}
          value={egress}
          onChange={(v) => {
            setEgress(v);
            setPage(1);
          }}
          w={140}
        />
      </Group>

      {isLoading ? (
        <Skeleton height={120} />
      ) : rows.length === 0 ? (
        <Text c="dimmed" ta="center" py="xl">
          {query.trim() || device || egress
            ? "No connections match your filter."
            : "No active connections right now."}
        </Text>
      ) : (
        <Table.ScrollContainer minWidth={1080} maxHeight={460}>
          {/* Fixed widths, so columns hold still as rates and byte counts change every poll;
              long names are truncated rather than allowed to widen their column. */}
          <Table
            verticalSpacing="xs"
            fz="sm"
            stickyHeader
            highlightOnHover
            layout="fixed"
            styles={{
              th: { whiteSpace: "nowrap" },
              td: { whiteSpace: "nowrap", overflow: "hidden" },
            }}
          >
            <Table.Thead>
              <Table.Tr>
                <Th label="Device" w={120} {...thProps("device")} />
                <Th label="Source" w={120} {...thProps("source")} />
                <Th label="Destination" {...thProps("destination")} />
                <Th label="Egress" w={120} {...thProps("egress")} />
                <Th label="Proto" w={70} {...thProps("proto")} />
                <Th label="State" w={110} {...thProps("state")} />
                <Th
                  label="↑ Rate"
                  align="right"
                  ta="right"
                  w={90}
                  {...thProps("up_rate")}
                />
                <Th
                  label="↓ Rate"
                  align="right"
                  ta="right"
                  w={90}
                  {...thProps("down_rate")}
                />
                <Th label="Up" align="right" ta="right" w={90} {...thProps("up")} />
                <Th label="Down" align="right" ta="right" w={90} {...thProps("down")} />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {/* Keyed by the flow, not its position, so a row stays put while the list polls. */}
              {pageRows.map((c) => (
                <Table.Tr key={connKey(c)}>
                  <Table.Td>
                    {/* Click a device to see only its flows. */}
                    <UnstyledButton
                      maw="100%"
                      onClick={() => {
                        setDevice(deviceLabel(c));
                        setPage(1);
                      }}
                    >
                      <Text size="sm" truncate title={deviceLabel(c)}>
                        {deviceLabel(c)}
                      </Text>
                    </UnstyledButton>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs" c="dimmed" ff="monospace" truncate title={c.src_ip}>
                      {c.src_ip}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    {/* "Why did this go that way?" is the question a flow raises. */}
                    <Anchor
                      href={href("rules", { domain: c.host ?? undefined, ip: c.dst_ip })}
                      size="sm"
                      ff="monospace"
                      c="var(--mantine-color-text)"
                      underline="hover"
                      display="block"
                      truncate
                      title={destination(c)}
                    >
                      {destination(c)}
                    </Anchor>
                  </Table.Td>
                  <Table.Td>
                    <EgressBadge egress={c.egress} />
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs" c="dimmed" tt="uppercase">
                      {c.proto}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs" c="dimmed">
                      {c.state ?? "—"}
                    </Text>
                  </Table.Td>
                  <Table.Td ta="right">
                    <Text
                      size="xs"
                      ff="monospace"
                      fw={c.up_bps > 0 ? 600 : undefined}
                      c={
                        c.up_bps > 0
                          ? "var(--mantine-color-teal-6)"
                          : "dimmed"
                      }
                    >
                      {c.up_bps > 0 ? rate(c.up_bps) : "—"}
                    </Text>
                  </Table.Td>
                  <Table.Td ta="right">
                    <Text
                      size="xs"
                      ff="monospace"
                      fw={c.down_bps > 0 ? 600 : undefined}
                      c={
                        c.down_bps > 0
                          ? "var(--mantine-color-blue-6)"
                          : "dimmed"
                      }
                    >
                      {c.down_bps > 0 ? rate(c.down_bps) : "—"}
                    </Text>
                  </Table.Td>
                  <Table.Td ta="right">
                    <Group gap={3} justify="flex-end" wrap="nowrap">
                      <IconArrowUp
                        size={12}
                        color="var(--mantine-color-teal-5)"
                      />
                      <Text size="xs" ff="monospace">
                        {bytes(c.up_bytes)}
                      </Text>
                    </Group>
                  </Table.Td>
                  <Table.Td ta="right">
                    <Group gap={3} justify="flex-end" wrap="nowrap">
                      <IconArrowDown
                        size={12}
                        color="var(--mantine-color-blue-5)"
                      />
                      <Text size="xs" ff="monospace">
                        {bytes(c.down_bytes)}
                      </Text>
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      )}

      {rows.length > PAGE_SIZE && (
        <Group justify="space-between" mt="md">
          <Text size="xs" c="dimmed">
            Showing {start + 1}–{start + pageRows.length} of {rows.length}
          </Text>
          <Pagination
            size="sm"
            total={totalPages}
            value={safePage}
            onChange={setPage}
          />
        </Group>
      )}
    </Card>
  );
}
