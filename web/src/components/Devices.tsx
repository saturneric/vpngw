import { useMemo, useState } from "react";
import {
  ActionIcon,
  Badge,
  Button,
  Card,
  Group,
  Menu,
  Select,
  Skeleton,
  Switch,
  Table,
  Text,
  TextInput,
  Title,
  Tooltip,
  UnstyledButton,
} from "@mantine/core";
import { modals } from "@mantine/modals";
import { notifications } from "@mantine/notifications";
import {
  IconArrowDown,
  IconArrowUp,
  IconDeviceMobile,
  IconDotsVertical,
  IconPlus,
  IconQrcode,
  IconSearch,
  IconTrash,
} from "@tabler/icons-react";
import { api, type Peer, type PeerStat } from "../lib/api";
import {
  usePeerMutation,
  usePeers,
  useTraffic,
  useTrafficHistory,
  useWgStats,
} from "../lib/hooks";
import { Sparkline } from "./TrafficChart";
import { bytes, isOnline, rate, since } from "../lib/format";
import { Hint } from "./Hint";
import { PeerDetail } from "./PeerDetail";

/** Below this many devices a search box is clutter. */
const SEARCH_FROM = 5;

type SortKey = "name" | "seen" | "traffic";

function AddDevice({ onAdded }: { onAdded: (peer: Peer) => void }) {
  const [name, setName] = useState("");
  const add = usePeerMutation(api.addPeer, {
    success: "Device added — scan the QR to connect it",
    error: "Could not add device",
  });
  const submit = () => {
    const n = name.trim();
    if (!n) return;
    add.mutate([n], {
      onSuccess: (peer) => {
        setName("");
        // Adding a device is only half the job; the QR is the obvious next step.
        onAdded(peer);
      },
    });
  };
  return (
    <Group gap="xs" wrap="nowrap">
      <TextInput
        value={name}
        placeholder="New device name, e.g. phone"
        aria-label="New device name"
        onChange={(e) => setName(e.currentTarget.value)}
        onKeyDown={(e) => e.key === "Enter" && submit()}
        w={{ base: 160, sm: 220 }}
        disabled={add.isPending}
      />
      <Button
        leftSection={<IconPlus size={16} />}
        onClick={submit}
        loading={add.isPending}
      >
        Add
      </Button>
    </Group>
  );
}

function DeviceRow({
  peer,
  stat,
  trend,
  onOpen,
}: {
  peer: Peer;
  stat: PeerStat | undefined;
  /** The last couple of minutes of this device's throughput, for the sparkline. */
  trend: [number, number][] | undefined;
  onOpen: () => void;
}) {
  const { data: traffic } = useTraffic();
  const flow = traffic?.devices.find((d) => d.public_key === peer.public_key);
  const online = isOnline(stat?.last_handshake_secs);
  // Older peers imported without their private key cannot have a config rendered for them.
  const canShow = peer.has_private_key !== false;

  const toggle = usePeerMutation(api.setEnabled, {
    error: "Could not change device",
  });
  const remove = usePeerMutation(api.deletePeer, {
    success: "Device removed",
    error: "Could not remove device",
  });

  const setEnabled = (enabled: boolean) => {
    const run = () =>
      toggle.mutate([peer.public_key, enabled], {
        // The API answers only once the kernel has followed, so this is worth saying.
        onSuccess: () =>
          notifications.show({
            message: `${peer.name} ${enabled ? "enabled" : "disabled"}`,
            color: "green",
          }),
      });
    if (enabled) return run();
    // Disabling cuts the device off mid-use, so it is worth one confirmation.
    modals.openConfirmModal({
      title: `Disable "${peer.name}"?`,
      children: (
        <Text size="sm">
          The device is disconnected immediately and cannot reconnect until it is enabled
          again. Its configuration is kept.
        </Text>
      ),
      labels: { confirm: "Disable", cancel: "Cancel" },
      confirmProps: { color: "orange" },
      onConfirm: run,
    });
  };

  const confirmDelete = () =>
    modals.openConfirmModal({
      title: `Delete "${peer.name}"?`,
      children: (
        <Text size="sm">
          This removes the device and revokes its access immediately. This cannot
          be undone.
        </Text>
      ),
      labels: { confirm: "Delete device", cancel: "Cancel" },
      confirmProps: { color: "red" },
      onConfirm: () => remove.mutate([peer.public_key]),
    });

  return (
    <Table.Tr opacity={peer.enabled ? 1 : 0.6}>
      <Table.Td>
        <Group gap="xs" wrap="nowrap">
          <IconDeviceMobile size={18} opacity={0.6} />
          <div style={{ minWidth: 0 }}>
            <UnstyledButton onClick={onOpen} maw="100%">
              <Text fw={600} size="sm" truncate>
                {peer.name}
              </Text>
            </UnstyledButton>
            <Text size="xs" c="dimmed" ff="monospace">
              {peer.address}
            </Text>
          </div>
        </Group>
      </Table.Td>
      <Table.Td>
        <Badge
          variant="light"
          color={!peer.enabled ? "orange" : online ? "teal" : "gray"}
          size="sm"
        >
          {!peer.enabled ? "disabled" : online ? "online" : "offline"}
        </Badge>
        <Text size="xs" c="dimmed" mt={2}>
          {since(stat?.last_handshake_secs)}
        </Text>
      </Table.Td>
      <Table.Td visibleFrom="sm">
        <Group gap={10} wrap="nowrap">
          {/* Space is held for the sparkline and for the longest rate ("1023 KB/s"), so a
              changing number never moves its neighbours. */}
          <div style={{ width: 72, flexShrink: 0 }}>
            {trend && <Sparkline points={trend} />}
          </div>
          <Group gap={2} wrap="nowrap">
            <IconArrowUp size={13} color="var(--mantine-color-teal-5)" />
            <Text size="xs" ff="monospace" w="9ch">
              {rate(flow?.up_bps ?? 0)}
            </Text>
          </Group>
          <Group gap={2} wrap="nowrap">
            <IconArrowDown size={13} color="var(--mantine-color-blue-5)" />
            <Text size="xs" ff="monospace" w="9ch">
              {rate(flow?.down_bps ?? 0)}
            </Text>
          </Group>
        </Group>
      </Table.Td>
      <Table.Td visibleFrom="md">
        {/* WireGuard counts from the gateway's side: what it received is what the device sent. */}
        <Text size="xs" c="dimmed" ff="monospace">
          ↑{bytes(stat?.rx_bytes ?? 0)} ↓{bytes(stat?.tx_bytes ?? 0)}
        </Text>
      </Table.Td>
      <Table.Td>
        <Group gap={4} justify="flex-end" wrap="nowrap">
          <Tooltip label={canShow ? "Show QR & config" : "Details"}>
            <ActionIcon
              variant="subtle"
              aria-label="Show device details"
              onClick={onOpen}
            >
              <IconQrcode size={18} />
            </ActionIcon>
          </Tooltip>
          <Tooltip label={peer.enabled ? "Enabled" : "Disabled"}>
            <Switch
              checked={peer.enabled}
              disabled={toggle.isPending}
              onChange={(e) => setEnabled(e.currentTarget.checked)}
              aria-label={`${peer.enabled ? "Disable" : "Enable"} ${peer.name}`}
            />
          </Tooltip>
          <Menu position="bottom-end" withinPortal>
            <Menu.Target>
              <ActionIcon variant="subtle" aria-label="More actions">
                <IconDotsVertical size={18} />
              </ActionIcon>
            </Menu.Target>
            <Menu.Dropdown>
              <Menu.Item leftSection={<IconQrcode size={16} />} onClick={onOpen}>
                Details, QR &amp; config
              </Menu.Item>
              <Menu.Divider />
              <Menu.Item
                color="red"
                leftSection={<IconTrash size={16} />}
                onClick={confirmDelete}
              >
                Delete device
              </Menu.Item>
            </Menu.Dropdown>
          </Menu>
        </Group>
      </Table.Td>
    </Table.Tr>
  );
}

export function Devices() {
  const { data: peers, isLoading } = usePeers();
  const { data: stats } = useWgStats();
  const { data: history } = useTrafficHistory("10m");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<SortKey>("name");
  // One detail modal for the whole table, so a just-created device can be opened before the
  // refreshed listing that contains it has arrived.
  const [open, setOpen] = useState<Peer | null>(null);

  const statOf = useMemo(() => {
    const m = new Map((stats ?? []).map((s) => [s.public_key, s]));
    return (pk: string) => m.get(pk);
  }, [stats]);

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = (peers ?? []).filter(
      (p) =>
        !q ||
        p.name.toLowerCase().includes(q) ||
        p.address.includes(q) ||
        (p.address6 ?? "").toLowerCase().includes(q),
    );
    const seen = (p: Peer) => statOf(p.public_key)?.last_handshake_secs ?? 0;
    const total = (p: Peer) => {
      const s = statOf(p.public_key);
      return (s?.rx_bytes ?? 0) + (s?.tx_bytes ?? 0);
    };
    return list.sort((a, b) =>
      sort === "seen"
        ? seen(b) - seen(a)
        : sort === "traffic"
          ? total(b) - total(a)
          : a.name.localeCompare(b.name),
    );
  }, [peers, query, sort, statOf]);

  // Follow the listing so a rename or toggle made in the modal shows up in it.
  const current = open
    ? (peers ?? []).find((p) => p.public_key === open.public_key) ?? open
    : null;
  const count = peers?.length ?? 0;

  return (
    <Card withBorder padding="lg" radius="md">
      <Group justify="space-between" mb="md" wrap="wrap">
        <Title order={2} size="h4">
          Devices
        </Title>
        <AddDevice onAdded={setOpen} />
      </Group>

      {count >= SEARCH_FROM && (
        <Group gap="sm" mb="md" wrap="nowrap">
          <TextInput
            placeholder="Search by name or address…"
            aria-label="Search devices"
            leftSection={<IconSearch size={16} />}
            value={query}
            onChange={(e) => setQuery(e.currentTarget.value)}
            style={{ flex: 1 }}
          />
          <Select
            aria-label="Sort devices"
            data={[
              { value: "name", label: "Name" },
              { value: "seen", label: "Last seen" },
              { value: "traffic", label: "Traffic" },
            ]}
            value={sort}
            onChange={(v) => v && setSort(v as SortKey)}
            allowDeselect={false}
            w={130}
          />
        </Group>
      )}

      {isLoading ? (
        <Skeleton height={120} />
      ) : count === 0 ? (
        <Text c="dimmed" ta="center" py="xl">
          No devices yet. Add one above to generate a WireGuard config.
        </Text>
      ) : rows.length === 0 ? (
        <Text c="dimmed" ta="center" py="xl">
          No device matches “{query.trim()}”.
        </Text>
      ) : (
        <Table.ScrollContainer minWidth={480}>
          {/* Fixed widths: with automatic layout every poll re-measured the columns, so a rate
              going from "112 B/s" to "48.4 KB/s" shifted the whole table. */}
          <Table verticalSpacing="sm" highlightOnHover layout="fixed">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Device</Table.Th>
                <Table.Th w={110}>Status</Table.Th>
                <Table.Th visibleFrom="sm" w={260}>
                  Now
                </Table.Th>
                <Table.Th visibleFrom="md" w={160}>
                  <Hint label="Counted by the gateway's WireGuard interface: ↑ sent by the device, ↓ received by it.">
                    <Text size="sm" fw={600} td="underline dotted">
                      Total
                    </Text>
                  </Hint>
                </Table.Th>
                <Table.Th ta="right" w={140}>
                  Actions
                </Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {rows.map((p) => (
                <DeviceRow
                  key={p.public_key}
                  peer={p}
                  stat={statOf(p.public_key)}
                  trend={history?.devices[p.public_key]?.slice(-120)}
                  onOpen={() => setOpen(p)}
                />
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      )}

      {current && (
        <PeerDetail peer={current} opened onClose={() => setOpen(null)} />
      )}
    </Card>
  );
}
