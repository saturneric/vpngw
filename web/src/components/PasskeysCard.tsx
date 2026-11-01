import { useState } from "react";
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { modals } from "@mantine/modals";
import { notifications } from "@mantine/notifications";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { IconFingerprint, IconLogout, IconTrash } from "@tabler/icons-react";
import { api } from "../lib/api";
import { createCredential, passkeysUsable } from "../lib/auth";
import { since } from "../lib/format";

const KEYS = { status: ["authStatus"], list: ["passkeys"] } as const;

/** Opt-in login: register, list and remove passkeys, or explain how to turn it on. */
export function PasskeysCard() {
  const qc = useQueryClient();
  const status = useQuery({ queryKey: KEYS.status, queryFn: api.authStatus });
  const available = status.data?.available ?? false;
  const list = useQuery({ queryKey: KEYS.list, queryFn: api.passkeys, enabled: available });
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);

  const refresh = () => {
    qc.invalidateQueries({ queryKey: KEYS.status });
    qc.invalidateQueries({ queryKey: KEYS.list });
  };

  const register = async () => {
    const n = name.trim();
    if (!n) return;
    setBusy(true);
    try {
      const { id, options } = await api.registerStart(n);
      await api.registerFinish(id, await createCredential(options));
      setName("");
      notifications.show({
        message: status.data?.enrolled
          ? `Passkey "${n}" added`
          : `Passkey "${n}" registered — the gateway now requires a passkey login`,
        color: "green",
      });
      refresh();
    } catch (e) {
      const cancelled = e instanceof DOMException && e.name === "NotAllowedError";
      notifications.show({
        title: "Passkey not registered",
        message: cancelled
          ? "The prompt was cancelled or timed out."
          : e instanceof Error
            ? e.message
            : String(e),
        color: "red",
      });
    } finally {
      setBusy(false);
    }
  };

  const remove = (id: string, label: string, last: boolean) =>
    modals.openConfirmModal({
      title: `Remove passkey "${label}"?`,
      children: (
        <Text size="sm">
          {last
            ? "This is the last passkey: removing it turns login off and opens the management API to anyone who can reach it."
            : "That device will no longer be able to log in."}
        </Text>
      ),
      labels: { confirm: "Remove", cancel: "Cancel" },
      confirmProps: { color: "red" },
      onConfirm: async () => {
        try {
          await api.deletePasskey(id);
          refresh();
        } catch (e) {
          notifications.show({
            title: "Could not remove passkey",
            message: e instanceof Error ? e.message : String(e),
            color: "red",
          });
        }
      },
    });

  const logout = async () => {
    await api.logout().catch(() => undefined);
    // Any request now 401s, which raises the login screen.
    qc.invalidateQueries();
  };

  return (
    <Card withBorder radius="md" padding="md">
      <Group justify="space-between" mb="xs">
        <Title order={3} size="h5">
          Passkey login
        </Title>
        {status.data && (
          <Badge
            variant="light"
            size="sm"
            color={!available ? "gray" : status.data.enrolled ? "teal" : "yellow"}
          >
            {!available ? "not configured" : status.data.enrolled ? "required" : "no passkey yet"}
          </Badge>
        )}
      </Group>

      {!available ? (
        <Text size="xs" c="dimmed">
          Off: the management API is open to anyone who can reach it. To require a passkey,
          serve the UI over HTTPS through a reverse proxy and set{" "}
          <Code>ui.passkey: {"{ rp_id: vpngw.example.com, origin: https://vpngw.example.com }"}</Code>
          , then restart.
        </Text>
      ) : (
        <Stack gap="sm">
          <Text size="xs" c="dimmed">
            {status.data?.enrolled
              ? "Every management request needs a passkey login. Add one per device you manage from."
              : "No passkey is registered yet, so the API is still open. Registering the first one turns login on."}
          </Text>

          {!passkeysUsable() && (
            <Alert color="yellow" variant="light">
              This page is not a secure context, so the browser cannot create passkeys here. Open
              it at <Code>{status.data?.origin}</Code>.
            </Alert>
          )}

          {(list.data?.length ?? 0) > 0 && (
            <Table fz="sm">
              <Table.Tbody>
                {list.data!.map((p) => (
                  <Table.Tr key={p.id}>
                    <Table.Td>
                      <Text size="sm" fw={600}>
                        {p.name}
                      </Text>
                      <Text size="xs" c="dimmed">
                        added {since(p.created_at)} · last used {since(p.last_used_at)}
                      </Text>
                    </Table.Td>
                    <Table.Td ta="right">
                      <ActionIcon
                        variant="subtle"
                        color="red"
                        aria-label={`Remove passkey ${p.name}`}
                        onClick={() => remove(p.id, p.name, list.data!.length === 1)}
                      >
                        <IconTrash size={16} />
                      </ActionIcon>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          )}

          <Group gap="xs" wrap="nowrap">
            <TextInput
              size="sm"
              placeholder="Name for this passkey, e.g. phone"
              aria-label="Passkey name"
              value={name}
              onChange={(e) => setName(e.currentTarget.value)}
              onKeyDown={(e) => e.key === "Enter" && register()}
              style={{ flex: 1 }}
              disabled={!passkeysUsable()}
            />
            <Button
              leftSection={<IconFingerprint size={16} />}
              onClick={register}
              loading={busy}
              disabled={!name.trim() || !passkeysUsable()}
            >
              {status.data?.enrolled ? "Add passkey" : "Register"}
            </Button>
          </Group>

          {status.data?.authenticated && (
            <Group justify="flex-end">
              <Button
                variant="subtle"
                size="xs"
                leftSection={<IconLogout size={14} />}
                onClick={logout}
              >
                Log out
              </Button>
            </Group>
          )}
        </Stack>
      )}
    </Card>
  );
}
