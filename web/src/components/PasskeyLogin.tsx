import { useState } from "react";
import { Alert, Button, Center, Paper, Stack, Text, Title } from "@mantine/core";
import { IconFingerprint, IconShieldLock } from "@tabler/icons-react";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import { getAssertion, passkeysUsable, unlock } from "../lib/auth";

/**
 * Shown in place of the app when a passkey is registered and this browser has no session.
 *
 * Nothing behind it polls — the app it replaces is unmounted — so it stays put until the
 * operator acts, and its own state is never reset underneath them.
 */
export function PasskeyLogin() {
  const qc = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const login = async () => {
    setBusy(true);
    setError(null);
    try {
      const { id, options } = await api.loginStart();
      await api.loginFinish(id, await getAssertion(options));
      unlock();
      // Everything cached before the login was a 401; fetch it all again.
      qc.resetQueries();
    } catch (e) {
      // A cancelled browser prompt is a DOMException named NotAllowedError; say it plainly.
      const name = e instanceof DOMException ? e.name : "";
      setError(
        name === "NotAllowedError"
          ? "The passkey prompt was cancelled or timed out."
          : e instanceof Error
            ? e.message
            : String(e),
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <Center mih="100vh" p="md">
      <Paper withBorder radius="md" p="xl" maw={420} w="100%">
        <Stack gap="md" align="center">
          <IconShieldLock size={32} color="var(--mantine-color-blue-5)" />
          <Title order={2} size="h3">
            vpngw
          </Title>
          {passkeysUsable() ? (
            <>
              <Text c="dimmed" size="sm" ta="center">
                Log in with a passkey registered for this gateway.
              </Text>
              <Button
                fullWidth
                leftSection={<IconFingerprint size={18} />}
                onClick={login}
                loading={busy}
                autoFocus
              >
                Log in with passkey
              </Button>
            </>
          ) : (
            <Alert color="yellow" variant="light" title="Passkeys need HTTPS">
              This page was opened over plain HTTP, where browsers disable passkeys. Open it
              through the HTTPS address configured as <code>ui.passkey.origin</code>.
            </Alert>
          )}
          {error && (
            <Alert color="red" variant="light" w="100%">
              {error}
            </Alert>
          )}
          <Text size="xs" c="dimmed" ta="center">
            Lost every passkey? On the host: <code>docker exec vpngw vpngw --reset-passkeys</code>
          </Text>
        </Stack>
      </Paper>
    </Center>
  );
}
