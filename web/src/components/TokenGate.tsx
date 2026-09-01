import { useState } from "react";
import {
  Alert,
  Button,
  Center,
  Code,
  Paper,
  PasswordInput,
  Stack,
  Text,
  Title,
} from "@mantine/core";
import { IconShieldLock } from "@tabler/icons-react";
import { useQueryClient } from "@tanstack/react-query";
import { auth } from "../lib/api";

/**
 * Asks for the API bearer token when the daemon rejects the current one.
 *
 * The management API can mint peers and hand out their configs, so it requires a token. The
 * daemon generates one on first boot and logs it; the user pastes it in here once and it is
 * kept in this browser's localStorage. Shown in place of the app rather than as a dismissible
 * dialog, since nothing below it can load without a working token.
 */
export function TokenGate() {
  const [value, setValue] = useState("");
  const qc = useQueryClient();

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!value.trim()) return;
    auth.set(value);
    // Drop every cached 401 so the app retries with the new token.
    qc.clear();
  };

  return (
    <Center mih="100vh" p="md">
      <Paper withBorder radius="md" p="xl" maw={460} w="100%">
        <form onSubmit={submit}>
          <Stack gap="md">
            <Stack gap={4} align="center">
              <IconShieldLock size={32} color="var(--mantine-color-blue-5)" />
              <Title order={2} size="h3">
                vpngw
              </Title>
              <Text c="dimmed" size="sm" ta="center">
                This gateway's management API requires an access token.
              </Text>
            </Stack>

            <Alert variant="light" color="blue" title="Where to find it">
              <Text size="sm">
                The daemon logs the token once at startup. With Docker:
              </Text>
              <Code block mt="xs">
                docker compose logs vpngw | grep &quot;API bearer token&quot;
              </Code>
              <Text size="sm" mt="xs">
                Or pin your own with <Code>ui.token</Code> in the config.
              </Text>
            </Alert>

            <PasswordInput
              label="Access token"
              placeholder="Paste the token"
              value={value}
              onChange={(e) => setValue(e.currentTarget.value)}
              autoFocus
              data-autofocus
            />
            <Button type="submit" disabled={!value.trim()}>
              Unlock
            </Button>
          </Stack>
        </form>
      </Paper>
    </Center>
  );
}
