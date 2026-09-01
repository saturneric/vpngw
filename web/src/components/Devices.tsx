import { useMemo, useState } from "react";
import {
  ActionIcon,
  Badge,
  Button,
  Card,
  Group,
  Menu,
  Skeleton,
  Switch,
  Table,
  Text,
  TextInput,
  Title,
  Tooltip,
} from "@mantine/core";
import { modals } from "@mantine/modals";
import {
  IconArrowDown,
  IconArrowUp,
  IconDeviceMobile,
  IconDotsVertical,
  IconPlus,
  IconQrcode,
  IconTrash,
} from "@tabler/icons-react";
import { api, type Peer } from "../lib/api";
import {
  usePeerMutation,
  usePeers,
  useTraffic,
  useWgStats,
} from "../lib/hooks";
import { bytes, isOnline, rate, since } from "../lib/format";
import { PeerDetail } from "./PeerDetail";

function AddDevice() {
  const [name, setName] = useState("");
  const add = usePeerMutation(api.addPeer, {
    success: "Device added",
    error: "Could not add device",
  });
  const submit = () => {
    const n = name.trim();
    if (!n) return;
    add.mutate([n], { onSuccess: () => setName("") });
  };
  return (
    <Group gap="xs" wrap="nowrap">
      <TextInput
        value={name}
        placeholder="New device name, e.g. phone"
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

function DeviceRow({ peer }: { peer: Peer }) {
  const { data: stats } = useWgStats();
  const { data: traffic } = useTraffic();
  const [detail, setDetail] = useState(false);

  const stat = stats?.find((s) => s.public_key === peer.public_key);
  const flow = traffic?.devices.find((d) => d.public_key === peer.public_key);
  const online = isOnline(stat?.last_handshake_secs);

  const toggle = usePeerMutation(api.setEnabled, {
    error: "Could not change device",
  });
  const remove = usePeerMutation(api.deletePeer, {
    success: "Device removed",
    error: "Could not remove device",
  });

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
    <>
      <Table.Tr>
        <Table.Td>
          <Group gap="xs" wrap="nowrap">
            <IconDeviceMobile size={18} opacity={0.6} />
            <div>
              <Text
                fw={600}
                size="sm"
                style={{ cursor: "pointer" }}
                onClick={() => setDetail(true)}
              >
                {peer.name}
              </Text>
              <Text size="xs" c="dimmed" ff="monospace">
                {peer.address}
              </Text>
            </div>
          </Group>
        </Table.Td>
        <Table.Td>
          <Badge
            variant="light"
            color={online ? "teal" : "gray"}
            size="sm"
          >
            {online ? "online" : "offline"}
          </Badge>
          <Text size="xs" c="dimmed" mt={2}>
            {since(stat?.last_handshake_secs)}
          </Text>
        </Table.Td>
        <Table.Td visibleFrom="sm">
          <Group gap={10} wrap="nowrap">
            <Group gap={2} wrap="nowrap">
              <IconArrowUp size={13} color="var(--mantine-color-teal-5)" />
              <Text size="xs" ff="monospace">
                {rate(flow?.up_bps ?? 0)}
              </Text>
            </Group>
            <Group gap={2} wrap="nowrap">
              <IconArrowDown size={13} color="var(--mantine-color-blue-5)" />
              <Text size="xs" ff="monospace">
                {rate(flow?.down_bps ?? 0)}
              </Text>
            </Group>
          </Group>
        </Table.Td>
        <Table.Td visibleFrom="md">
          <Text size="xs" c="dimmed" ff="monospace">
            ↑{bytes(stat?.rx_bytes ?? 0)} ↓{bytes(stat?.tx_bytes ?? 0)}
          </Text>
        </Table.Td>
        <Table.Td>
          <Group gap={4} justify="flex-end" wrap="nowrap">
            <Tooltip label="Show QR & config">
              <ActionIcon
                variant="subtle"
                aria-label="Show QR and config"
                onClick={() => setDetail(true)}
              >
                <IconQrcode size={18} />
              </ActionIcon>
            </Tooltip>
            <Tooltip label={peer.enabled ? "Enabled" : "Disabled"}>
              <Switch
                checked={peer.enabled}
                onChange={(e) =>
                  toggle.mutate([peer.public_key, e.currentTarget.checked])
                }
                aria-label="Enable device"
              />
            </Tooltip>
            <Menu position="bottom-end" withinPortal>
              <Menu.Target>
                <ActionIcon variant="subtle" aria-label="More actions">
                  <IconDotsVertical size={18} />
                </ActionIcon>
              </Menu.Target>
              <Menu.Dropdown>
                <Menu.Item
                  leftSection={<IconQrcode size={16} />}
                  onClick={() => setDetail(true)}
                >
                  QR &amp; config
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
      <PeerDetail peer={peer} opened={detail} onClose={() => setDetail(false)} />
    </>
  );
}

export function Devices() {
  const { data: peers, isLoading } = usePeers();
  const sorted = useMemo(
    () => [...(peers ?? [])].sort((a, b) => a.name.localeCompare(b.name)),
    [peers],
  );

  return (
    <Card withBorder padding="lg" radius="md">
      <Group justify="space-between" mb="md" wrap="wrap">
        <Title order={2} size="h4">
          Devices
        </Title>
        <AddDevice />
      </Group>

      {isLoading ? (
        <Skeleton height={120} />
      ) : sorted.length === 0 ? (
        <Text c="dimmed" ta="center" py="xl">
          No devices yet. Add one above to generate a WireGuard config.
        </Text>
      ) : (
        <Table.ScrollContainer minWidth={480}>
          <Table verticalSpacing="sm" highlightOnHover>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Device</Table.Th>
                <Table.Th>Status</Table.Th>
                <Table.Th visibleFrom="sm">Now</Table.Th>
                <Table.Th visibleFrom="md">Total</Table.Th>
                <Table.Th ta="right">Actions</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {sorted.map((p) => (
                <DeviceRow key={p.public_key} peer={p} />
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      )}
    </Card>
  );
}
