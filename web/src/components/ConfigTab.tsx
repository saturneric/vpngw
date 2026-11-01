import { useEffect, useState } from "react";
import {
  Alert,
  Badge,
  Box,
  ScrollArea,
  Button,
  Card,
  Code,
  Group,
  List,
  Loader,
  Stack,
  Text,
  Textarea,
  Title,
} from "@mantine/core";
import { modals } from "@mantine/modals";
import { notifications } from "@mantine/notifications";
import { useQueryClient } from "@tanstack/react-query";
import {
  IconAlertTriangle,
  IconCheck,
  IconDeviceFloppy,
  IconLock,
  IconRotate,
} from "@tabler/icons-react";
import { api, type ConfigOutcome } from "../lib/api";
import { useConfig, keys } from "../lib/hooks";
import { hunks, lineDiff } from "../lib/diff";
import { PasskeysCard } from "./PasskeysCard";

/** The change about to be applied, as a compact diff against what the daemon is running. */
function ChangePreview({ before, after }: { before: string; after: string }) {
  const lines = hunks(lineDiff(before, after));
  const added = lines.filter((l) => l?.op === "+").length;
  const removed = lines.filter((l) => l?.op === "-").length;
  return (
    <Stack gap="xs">
      <Text size="sm">
        <Text span c="teal" fw={600}>
          +{added}
        </Text>{" "}
        <Text span c="red" fw={600}>
          −{removed}
        </Text>{" "}
        lines. The file is rewritten in normalized form; the old one is kept as{" "}
        <Code>config.yaml.bak</Code>.
      </Text>
      <ScrollArea.Autosize mah={360} type="auto">
        <Box component="pre" m={0} fz={12} ff="monospace">
          {lines.map((l, i) =>
            l === null ? (
              <Box key={i} c="dimmed">
                ⋯
              </Box>
            ) : (
              <Box
                key={i}
                px={4}
                bg={
                  l.op === "+"
                    ? "var(--mantine-color-teal-light)"
                    : l.op === "-"
                      ? "var(--mantine-color-red-light)"
                      : undefined
                }
              >
                {l.op} {l.text}
              </Box>
            ),
          )}
        </Box>
      </ScrollArea.Autosize>
    </Stack>
  );
}

/** What the daemon said about a submission. */
function Result({ outcome }: { outcome: ConfigOutcome }) {
  const restart = outcome.restart_required;
  return (
    <Stack gap="xs">
      <Alert
        color={outcome.applied ? "teal" : "blue"}
        variant="light"
        icon={<IconCheck size={16} />}
        title={outcome.applied ? "Applied" : "Valid"}
      >
        <Text size="sm">{outcome.detail}</Text>
        {outcome.generation !== undefined && outcome.generation !== null && (
          <Text size="xs" c="dimmed" mt={4}>
            generation {outcome.generation}
          </Text>
        )}
      </Alert>

      {restart.length > 0 && (
        // Said plainly: these are written, but the running process cannot adopt them. An
        // operator who moved `ui.listen` and saw only "applied" would reasonably conclude the
        // port had moved.
        <Alert
          color="yellow"
          variant="light"
          icon={<IconAlertTriangle size={16} />}
          title="Takes effect at the next restart"
        >
          <Text size="sm">
            The controller reconciles the kernel, not the process. These cannot be adopted by
            the daemon that is already running:
          </Text>
          <List size="sm" mt={4}>
            {restart.map((f) => (
              <List.Item key={f}>
                <Code>{f}</Code>
              </List.Item>
            ))}
          </List>
        </Alert>
      )}
    </Stack>
  );
}

/** Read and change the configuration the daemon was started from.
 *
 *  Secrets are shown as `<redacted>`; leaving the sentinel in place keeps the existing value,
 *  and replacing it sets a new one. The daemon refuses to write a document whose secrets are
 *  still redacted with nothing behind them, so a new upstream must carry its own key. */
export function ConfigTab() {
  const { data, isLoading, error } = useConfig();
  const qc = useQueryClient();

  const [draft, setDraft] = useState("");
  const [loaded, setLoaded] = useState<string | null>(null);
  const [busy, setBusy] = useState<null | "validate" | "apply">(null);
  const [outcome, setOutcome] = useState<ConfigOutcome | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  // Seed the editor once the document arrives, and again after an apply replaces it. Keyed on
  // the fetched text so a refetch that changed nothing does not discard an in-progress edit.
  useEffect(() => {
    if (data && data.yaml !== loaded) {
      setDraft(data.yaml);
      setLoaded(data.yaml);
    }
  }, [data, loaded]);

  const dirty = data !== undefined && draft !== data.yaml;

  // The tab stays mounted, so switching views keeps the draft; closing or reloading the page
  // would still lose it, and the browser asks first.
  useEffect(() => {
    if (!dirty) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);

  const run = async (mode: "validate" | "apply") => {
    setBusy(mode);
    setOutcome(null);
    setFailure(null);
    try {
      const res =
        mode === "apply" ? await api.configApply(draft) : await api.configValidate(draft);
      setOutcome(res);
      if (mode === "validate") {
        notifications.show({ message: "Valid — the gateway could apply this", color: "teal" });
      }
      if (mode === "apply") {
        notifications.show({ message: res.detail, color: "green" });
        // Everything downstream of the configuration moved with it.
        for (const k of [keys.config, keys.rules, keys.plan, keys.status, keys.controller]) {
          qc.invalidateQueries({ queryKey: k });
        }
      }
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      setFailure(message);
      if (mode === "apply") {
        notifications.show({ title: "Not applied", message, color: "red" });
      }
    } finally {
      setBusy(null);
    }
  };

  if (isLoading) {
    return (
      <Card withBorder radius="md" padding="xl">
        <Group justify="center">
          <Loader size="sm" />
        </Group>
      </Card>
    );
  }

  if (error || !data) {
    return (
      <Alert color="red" variant="light" title="Could not read the configuration">
        {(error as Error)?.message ?? "unknown error"}
      </Alert>
    );
  }

  return (
    <Stack gap="lg">
      <PasskeysCard />

      <Card withBorder radius="md" padding="md">
        <Group justify="space-between" mb="xs">
          <Title order={3} size="h5">
            Configuration
          </Title>
          <Group gap="xs">
            <Badge variant="light" size="sm">
              generation {data.generation}
            </Badge>
            {!data.writable && (
              <Badge variant="light" color="gray" size="sm" leftSection={<IconLock size={12} />}>
                read-only
              </Badge>
            )}
          </Group>
        </Group>

        <Text size="xs" c="dimmed">
          <Code>{data.path}</Code> — the path inside the daemon, which under Docker is not a path
          on the host. Secrets are shown as <Code>&lt;redacted&gt;</Code>: leave the placeholder
          and the existing value is kept, replace it and the replacement is used.
        </Text>
        {/* serde_yaml cannot round-trip comments, so saying so beats letting someone discover it. */}
        <Text size="xs" c="dimmed" mt={4}>
          Applying rewrites the file in normalized form — comments and ordering are not preserved.
          The previous contents are kept beside it as <Code>config.yaml.bak</Code>.
        </Text>

        {!data.writable && (
          <Alert color="gray" variant="light" mt="md" icon={<IconLock size={16} />}>
            {data.readonly_reason}
          </Alert>
        )}
      </Card>

      <Card withBorder radius="md" padding="md">
        <Textarea
          value={draft}
          onChange={(e) => setDraft(e.currentTarget.value)}
          autosize
          minRows={20}
          maxRows={44}
          disabled={!data.writable}
          styles={{ input: { fontFamily: "monospace", fontSize: 12 } }}
        />

        <Group mt="md" justify="space-between">
          <Group gap="xs">
            <Button
              variant="default"
              leftSection={<IconRotate size={16} />}
              onClick={() => {
                setDraft(data.yaml);
                setOutcome(null);
                setFailure(null);
              }}
              disabled={!dirty}
            >
              Revert
            </Button>
            {dirty && (
              <Text size="xs" c="dimmed">
                unsaved changes
              </Text>
            )}
          </Group>
          <Group gap="xs">
            {/* Validate does everything applying does short of writing — including compiling a
                plan the controller could converge on — so it is a real check, not a parse. */}
            <Button
              variant="default"
              onClick={() => run("validate")}
              loading={busy === "validate"}
              disabled={busy !== null}
            >
              Check
            </Button>
            <Button
              leftSection={<IconDeviceFloppy size={16} />}
              onClick={() =>
                // Applying rewrites the file and reconfigures the kernel, so show what changes.
                modals.openConfirmModal({
                  title: "Apply this change?",
                  size: "xl",
                  children: <ChangePreview before={data.yaml} after={draft} />,
                  labels: { confirm: "Apply", cancel: "Keep editing" },
                  onConfirm: () => run("apply"),
                })
              }
              loading={busy === "apply"}
              disabled={busy !== null || !data.writable || !dirty}
            >
              Apply
            </Button>
          </Group>
        </Group>
      </Card>

      {failure && (
        <Alert
          color="red"
          variant="light"
          icon={<IconAlertTriangle size={16} />}
          title="Rejected — nothing was changed"
        >
          <Text size="sm" style={{ whiteSpace: "pre-wrap" }}>
            {failure}
          </Text>
        </Alert>
      )}

      {outcome && <Result outcome={outcome} />}
    </Stack>
  );
}
