import {
  Button,
  Center,
  CopyButton,
  Group,
  Image,
  Loader,
  Modal,
  ScrollArea,
  Table,
  Tabs,
  Text,
} from "@mantine/core";
import {
  IconCheck,
  IconCopy,
  IconDownload,
  IconFileText,
  IconListSearch,
  IconQrcode,
} from "@tabler/icons-react";
import { useQuery } from "@tanstack/react-query";
import { api, type Peer } from "../lib/api";
import { usePeerDns } from "../lib/hooks";
import { clock } from "../lib/format";

/**
 * The peer's config QR, fetched with the API client so the request carries the bearer
 * token. Only fetched while the modal is open, so closing it doesn't keep the key material
 * in the query cache longer than needed.
 */
function QrImage({ peer, enabled }: { peer: Peer; enabled: boolean }) {
  const { data, isLoading, isError } = useQuery({
    queryKey: ["peerQr", peer.public_key],
    queryFn: () => api.peerQr(peer.public_key),
    enabled,
  });

  if (isLoading && enabled) return <Loader size="sm" />;
  if (isError || !data) return <Text c="dimmed">Could not load the QR code.</Text>;

  return (
    <Image
      src={`data:image/svg+xml;utf8,${encodeURIComponent(data)}`}
      alt="WireGuard config QR code"
      w={240}
      h={240}
      bg="white"
      p="sm"
      radius="md"
    />
  );
}

function ConfigTab({ peer }: { peer: Peer }) {
  const { data, isLoading, isError } = useQuery({
    queryKey: ["peerConfig", peer.public_key],
    queryFn: () => api.peerConfig(peer.public_key),
  });

  const download = () => {
    if (!data) return;
    const file = `${peer.name.replace(/[^A-Za-z0-9_-]/g, "_") || "wg"}.conf`;
    const url = URL.createObjectURL(new Blob([data], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = file;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (isLoading)
    return (
      <Center py="xl">
        <Loader />
      </Center>
    );
  if (isError || !data)
    return (
      <Text c="red" py="md">
        Could not load config.
      </Text>
    );

  return (
    <>
      <ScrollArea.Autosize mah={280} type="auto">
        <Text className="mono-block" p="xs">
          {data}
        </Text>
      </ScrollArea.Autosize>
      <Group mt="md">
        <CopyButton value={data}>
          {({ copied, copy }) => (
            <Button
              variant="light"
              color={copied ? "teal" : "blue"}
              leftSection={
                copied ? <IconCheck size={16} /> : <IconCopy size={16} />
              }
              onClick={copy}
            >
              {copied ? "Copied" : "Copy"}
            </Button>
          )}
        </CopyButton>
        <Button
          variant="light"
          leftSection={<IconDownload size={16} />}
          onClick={download}
        >
          Download .conf
        </Button>
      </Group>
    </>
  );
}

function DnsTab({ peer, active }: { peer: Peer; active: boolean }) {
  const { data, isLoading } = usePeerDns(peer.public_key, active);

  if (isLoading)
    return (
      <Center py="xl">
        <Loader />
      </Center>
    );
  if (!data || data.length === 0)
    return (
      <Text c="dimmed" py="md" ta="center">
        No recent DNS lookups from this device.
      </Text>
    );

  return (
    <ScrollArea.Autosize mah={320} type="auto">
      <Table stickyHeader verticalSpacing={6} fz="xs">
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Time</Table.Th>
            <Table.Th>Name</Table.Th>
            <Table.Th>Type</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {[...data].reverse().map((q, i) => (
            <Table.Tr key={`${q.ts}-${q.name}-${i}`}>
              <Table.Td c="dimmed" style={{ whiteSpace: "nowrap" }}>
                {clock(q.ts)}
              </Table.Td>
              <Table.Td ff="monospace">{q.name}</Table.Td>
              <Table.Td c="dimmed">{q.qtype}</Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </ScrollArea.Autosize>
  );
}

export function PeerDetail({
  peer,
  opened,
  onClose,
}: {
  peer: Peer;
  opened: boolean;
  onClose: () => void;
}) {
  return (
    <Modal
      opened={opened}
      onClose={onClose}
      title={peer.name}
      size="md"
      centered
    >
      <Tabs defaultValue="qr" keepMounted={false}>
        <Tabs.List mb="md">
          <Tabs.Tab value="qr" leftSection={<IconQrcode size={16} />}>
            QR code
          </Tabs.Tab>
          <Tabs.Tab value="config" leftSection={<IconFileText size={16} />}>
            Config
          </Tabs.Tab>
          <Tabs.Tab value="dns" leftSection={<IconListSearch size={16} />}>
            DNS
          </Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="qr">
          <Text size="sm" c="dimmed" mb="sm">
            Scan with the WireGuard app to add this device.
          </Text>
          <Center>
            <QrImage peer={peer} enabled={opened} />
          </Center>
        </Tabs.Panel>

        <Tabs.Panel value="config">
          {opened && <ConfigTab peer={peer} />}
        </Tabs.Panel>

        <Tabs.Panel value="dns">
          <DnsTab peer={peer} active={opened} />
        </Tabs.Panel>
      </Tabs>
    </Modal>
  );
}
