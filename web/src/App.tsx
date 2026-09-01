import {
  ActionIcon,
  AppShell,
  Badge,
  Container,
  Group,
  Stack,
  Tabs,
  Text,
  Title,
  Tooltip,
  useComputedColorScheme,
  useMantineColorScheme,
} from "@mantine/core";
import {
  IconArrowDown,
  IconArrowUp,
  IconLayoutDashboard,
  IconMoon,
  IconRoute,
  IconShieldLock,
  IconSun,
} from "@tabler/icons-react";
import { useStatus, useTraffic } from "./lib/hooks";
import { UnauthorizedError } from "./lib/api";
import { TokenGate } from "./components/TokenGate";
import { rate } from "./lib/format";
import { Overview } from "./components/Overview";
import { Devices } from "./components/Devices";
import { Activity } from "./components/Activity";
import { Rules } from "./components/Rules";

function ColorSchemeToggle() {
  const { setColorScheme } = useMantineColorScheme();
  const scheme = useComputedColorScheme("dark");
  const next = scheme === "dark" ? "light" : "dark";
  return (
    <Tooltip label={`Switch to ${next} mode`}>
      <ActionIcon
        variant="default"
        size="lg"
        aria-label="Toggle color scheme"
        onClick={() => setColorScheme(next)}
      >
        {scheme === "dark" ? <IconSun size={18} /> : <IconMoon size={18} />}
      </ActionIcon>
    </Tooltip>
  );
}

/** Live aggregate up/down throughput, shown in the header. */
function ThroughputPill() {
  const { data } = useTraffic();
  return (
    <Group gap="md" wrap="nowrap">
      <Group gap={4} wrap="nowrap">
        <IconArrowUp size={15} color="var(--mantine-color-teal-5)" />
        <Text size="sm" fw={600} ff="monospace">
          {rate(data?.up_bps ?? 0)}
        </Text>
      </Group>
      <Group gap={4} wrap="nowrap">
        <IconArrowDown size={15} color="var(--mantine-color-blue-5)" />
        <Text size="sm" fw={600} ff="monospace">
          {rate(data?.down_bps ?? 0)}
        </Text>
      </Group>
    </Group>
  );
}

export default function App() {
  const status = useStatus();
  // A 401 means the token is missing or wrong — ask for it rather than rendering an app
  // whose every panel would fail to load.
  if (status.error instanceof UnauthorizedError) return <TokenGate />;
  const reachable = !status.isError;

  return (
    <AppShell header={{ height: 60 }} padding="md">
      <AppShell.Header>
        <Container size="lg" h="100%">
          <Group h="100%" justify="space-between" wrap="nowrap">
            <Group gap="xs" wrap="nowrap">
              <IconShieldLock size={22} color="var(--mantine-color-blue-5)" />
              <Title order={1} size="h4">
                vpngw
              </Title>
              <Badge
                variant="dot"
                color={reachable ? "teal" : "red"}
                visibleFrom="xs"
              >
                {reachable ? "online" : "unreachable"}
              </Badge>
            </Group>
            <Group gap="lg" wrap="nowrap">
              <ThroughputPill />
              <ColorSchemeToggle />
            </Group>
          </Group>
        </Container>
      </AppShell.Header>

      <AppShell.Main>
        <Container size="lg">
          <Tabs defaultValue="dashboard" keepMounted={false}>
            <Tabs.List mb="lg">
              <Tabs.Tab
                value="dashboard"
                leftSection={<IconLayoutDashboard size={16} />}
              >
                Dashboard
              </Tabs.Tab>
              <Tabs.Tab value="rules" leftSection={<IconRoute size={16} />}>
                Rules
              </Tabs.Tab>
            </Tabs.List>

            <Tabs.Panel value="dashboard">
              <Stack gap="lg">
                <Overview />
                <Devices />
                <Activity />
              </Stack>
            </Tabs.Panel>

            <Tabs.Panel value="rules">
              <Rules />
            </Tabs.Panel>
          </Tabs>
        </Container>
      </AppShell.Main>
    </AppShell>
  );
}
