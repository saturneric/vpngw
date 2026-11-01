import { useMemo, useState } from "react";
import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Button,
  Center,
  Code,
  CopyButton,
  Group,
  Image,
  Loader,
  Modal,
  ScrollArea,
  SimpleGrid,
  Stack,
  Table,
  Tabs,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import {
  IconCheck,
  IconCopy,
  IconDownload,
  IconFileText,
  IconInfoCircle,
  IconListSearch,
  IconPencil,
  IconQrcode,
  IconSearch,
  IconX,
} from "@tabler/icons-react";
import { useQuery } from "@tanstack/react-query";
import { api, type Peer } from "../lib/api";
import { usePeerDns, usePeerMutation } from "../lib/hooks";
import { clock } from "../lib/format";
import { href } from "../lib/route";

/** A filename-safe stem for downloads, from the device name. */
const stem = (peer: Peer) => peer.name.replace(/[^A-Za-z0-9_-]/g, "_") || "wg";

function save(blob: Blob, file: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = file;
  a.click();
  URL.revokeObjectURL(url);
}

/** Rasterise the QR's SVG to a PNG — what a phone's photo picker and most chat apps accept. */
async function svgToPng(svg: string, size = 720): Promise<Blob> {
  const img = new window.Image();
  img.src = `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
  await img.decode();
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = size;
  const ctx = canvas.getContext("2d")!;
  ctx.fillStyle = "#fff"; // a transparent QR is unreadable on a dark background
  ctx.fillRect(0, 0, size, size);
  const pad = size * 0.06;
  ctx.drawImage(img, pad, pad, size - 2 * pad, size - 2 * pad);
  return new Promise((resolve, reject) =>
    canvas.toBlob((b) => (b ? resolve(b) : reject(new Error("PNG encoding failed"))), "image/png"),
  );
}

/** Said plainly up front, rather than as a failed fetch: the gateway cannot render this. */
function NoKey() {
  return (
    <Alert variant="light" color="gray" icon={<IconInfoCircle size={16} />}>
      The gateway does not hold this device's private key (it was added with its own key), so it
      cannot produce a config or QR for it. Use the config the device was set up with.
    </Alert>
  );
}

/**
 * The peer's config QR. Only fetched while the modal is open, so closing it doesn't keep the key
 * material in the query cache longer than needed.
 */
function QrPanel({ peer }: { peer: Peer }) {
  const { data, isLoading, isError } = useQuery({
    queryKey: ["peerQr", peer.public_key],
    queryFn: () => api.peerQr(peer.public_key),
    gcTime: 0,
  });

  if (isLoading) return <Loader size="sm" />;
  if (isError || !data) return <Text c="red">Could not load the QR code.</Text>;

  return (
    <Stack align="center" gap="sm">
      <Image
        src={`data:image/svg+xml;utf8,${encodeURIComponent(data)}`}
        alt="WireGuard config QR code"
        w={240}
        h={240}
        bg="white"
        p="sm"
        radius="md"
      />
      <Button
        variant="light"
        size="xs"
        leftSection={<IconDownload size={14} />}
        onClick={async () => save(await svgToPng(data), `${stem(peer)}.png`)}
      >
        Download PNG
      </Button>
    </Stack>
  );
}

function ConfigPanel({ peer }: { peer: Peer }) {
  const { data, isLoading, isError } = useQuery({
    queryKey: ["peerConfig", peer.public_key],
    queryFn: () => api.peerConfig(peer.public_key),
    gcTime: 0,
  });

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
              leftSection={copied ? <IconCheck size={16} /> : <IconCopy size={16} />}
              onClick={copy}
            >
              {copied ? "Copied" : "Copy"}
            </Button>
          )}
        </CopyButton>
        <Button
          variant="light"
          leftSection={<IconDownload size={16} />}
          onClick={() => save(new Blob([data], { type: "text/plain" }), `${stem(peer)}.conf`)}
        >
          Download .conf
        </Button>
      </Group>
    </>
  );
}

/** Recent lookups, newest first. Each name opens the Rules lookup for it — "why did that go
 *  where it went?" is the question a DNS log raises. */
function DnsPanel({ peer, onNavigate }: { peer: Peer; onNavigate: () => void }) {
  const { data, isLoading } = usePeerDns(peer.public_key, true);
  const [query, setQuery] = useState("");

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = [...(data ?? [])].reverse();
    return q ? list.filter((r) => r.name.toLowerCase().includes(q)) : list;
  }, [data, query]);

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
    <Stack gap="xs">
      <TextInput
        size="xs"
        placeholder="Filter names…"
        aria-label="Filter DNS lookups"
        leftSection={<IconSearch size={14} />}
        value={query}
        onChange={(e) => setQuery(e.currentTarget.value)}
      />
      <ScrollArea.Autosize mah={320} type="auto">
        <Table stickyHeader verticalSpacing={6} fz="xs">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Time</Table.Th>
              <Table.Th>Name</Table.Th>
              <Table.Th>Type</Table.Th>
              <Table.Th>Answer</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {rows.map((q, i) => (
              <Table.Tr key={`${q.ts}-${q.name}-${q.qtype}-${i}`}>
                <Table.Td c="dimmed" style={{ whiteSpace: "nowrap" }}>
                  {clock(q.ts)}
                </Table.Td>
                <Table.Td ff="monospace">
                  <Tooltip label="Where does this go?" openDelay={400}>
                    <Anchor
                      href={href("rules", { domain: q.name.replace(/\.$/, "") })}
                      onClick={onNavigate}
                      size="xs"
                      ff="monospace"
                    >
                      {q.name}
                    </Anchor>
                  </Tooltip>
                </Table.Td>
                <Table.Td c="dimmed">{q.qtype}</Table.Td>
                <Table.Td c="dimmed" ff="monospace">
                  {q.answers.length === 0
                    ? "—"
                    : q.answers.length === 1
                      ? q.answers[0]
                      : `${q.answers[0]} +${q.answers.length - 1}`}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </ScrollArea.Autosize>
      {rows.length === 0 && (
        <Text size="xs" c="dimmed" ta="center">
          Nothing matches.
        </Text>
      )}
    </Stack>
  );
}

function InfoPanel({ peer }: { peer: Peer }) {
  const field = (label: string, value: React.ReactNode) => (
    <div>
      <Text size="xs" c="dimmed">
        {label}
      </Text>
      <Text size="sm">{value}</Text>
    </div>
  );
  return (
    <Stack gap="sm">
      <SimpleGrid cols={2} spacing="sm">
        {field("IPv4", <Code>{peer.address}</Code>)}
        {field("IPv6", peer.address6 ? <Code>{peer.address6}</Code> : "—")}
        {field("Added", new Date(peer.created_at * 1000).toLocaleString())}
        {field(
          "State",
          <Badge size="sm" variant="light" color={peer.enabled ? "teal" : "orange"}>
            {peer.enabled ? "enabled" : "disabled"}
          </Badge>,
        )}
      </SimpleGrid>
      <div>
        <Text size="xs" c="dimmed">
          Public key
        </Text>
        <Group gap={4} wrap="nowrap">
          <Code style={{ wordBreak: "break-all" }}>{peer.public_key}</Code>
          <CopyButton value={peer.public_key}>
            {({ copied, copy }) => (
              <ActionIcon variant="subtle" onClick={copy} aria-label="Copy public key">
                {copied ? <IconCheck size={14} /> : <IconCopy size={14} />}
              </ActionIcon>
            )}
          </CopyButton>
        </Group>
      </div>
    </Stack>
  );
}

/** The modal title: the device name, editable in place. */
function Title({ peer }: { peer: Peer }) {
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState(peer.name);
  const rename = usePeerMutation(api.renamePeer, {
    success: "Device renamed",
    error: "Could not rename device",
  });
  const submit = () => {
    const n = name.trim();
    if (!n || n === peer.name) return setEditing(false);
    rename.mutate([peer.public_key, n], { onSuccess: () => setEditing(false) });
  };

  if (!editing)
    return (
      <Group gap={4} wrap="nowrap">
        <Text fw={600}>{peer.name}</Text>
        <ActionIcon
          variant="subtle"
          size="sm"
          aria-label="Rename device"
          onClick={() => {
            setName(peer.name);
            setEditing(true);
          }}
        >
          <IconPencil size={14} />
        </ActionIcon>
      </Group>
    );

  return (
    <Group gap={4} wrap="nowrap">
      <TextInput
        size="xs"
        value={name}
        aria-label="Device name"
        onChange={(e) => setName(e.currentTarget.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter") submit();
          if (e.key === "Escape") {
            e.stopPropagation(); // close the editor, not the modal
            setEditing(false);
          }
        }}
        disabled={rename.isPending}
        autoFocus
      />
      <ActionIcon variant="subtle" size="sm" aria-label="Save name" onClick={submit} loading={rename.isPending}>
        <IconCheck size={14} />
      </ActionIcon>
      <ActionIcon variant="subtle" size="sm" aria-label="Cancel" onClick={() => setEditing(false)}>
        <IconX size={14} />
      </ActionIcon>
    </Group>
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
  const canShow = peer.has_private_key !== false;
  return (
    <Modal opened={opened} onClose={onClose} title={<Title peer={peer} />} size="md" centered>
      <Tabs defaultValue={canShow ? "qr" : "info"} keepMounted={false}>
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
          <Tabs.Tab value="info" leftSection={<IconInfoCircle size={16} />}>
            Info
          </Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="qr">
          {canShow ? (
            <>
              <Text size="sm" c="dimmed" mb="sm">
                Scan with the WireGuard app to add this device.
              </Text>
              <Center>
                <QrPanel peer={peer} />
              </Center>
            </>
          ) : (
            <NoKey />
          )}
        </Tabs.Panel>

        <Tabs.Panel value="config">{canShow ? <ConfigPanel peer={peer} /> : <NoKey />}</Tabs.Panel>

        <Tabs.Panel value="dns">
          <DnsPanel peer={peer} onNavigate={onClose} />
        </Tabs.Panel>

        <Tabs.Panel value="info">
          <InfoPanel peer={peer} />
        </Tabs.Panel>
      </Tabs>
    </Modal>
  );
}
