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
  IconServerCog,
  IconSettings,
  IconShieldLock,
  IconSun,
} from "@tabler/icons-react";
import { useController, useTraffic } from "./lib/hooks";
import { rate } from "./lib/format";
import { useRoute, type Tab } from "./lib/route";
import { useLocked } from "./lib/auth";
import { PasskeyLogin } from "./components/PasskeyLogin";
import { Overview } from "./components/Overview";
import { Devices } from "./components/Devices";
import { Activity } from "./components/Activity";
import { Rules } from "./components/Rules";
import { System } from "./components/System";
import { ConfigTab } from "./components/ConfigTab";
import { GatewayStatus } from "./components/GatewayStatus";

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

/** The gateway's real state, not merely whether the API answered.
 *
 *  This used to say "online" whenever `/api/status` returned 200, which is a reachability check
 *  wearing a health badge — a degraded controller and a healthy one looked identical.
 *
 *  It reads `/api/controller` rather than `/api/health` on purpose: health answers 503 when
 *  unhealthy, and the client throws on any non-2xx, so "unhealthy" and "unreachable" would be
 *  indistinguishable — a worse bug than the one being fixed. */
function HealthBadge() {
  const { data, isError } = useController();
  const [color, label] = (() => {
    if (isError || !data) return ["red", "unreachable"];
    switch (data.phase) {
      case "converged":
        // Deliberately not "healthy": converged means the kernel matches the plan, which is a
        // narrower claim than everything being well.
        return ["teal", "converged"];
      case "reconciling":
        return ["yellow", "reconciling"];
      case "degraded":
        return ["red", "degraded"];
      case "disabled":
        return ["gray", "no kernel"];
      default:
        return ["gray", "unknown"];
    }
  })();

  const tooltip =
    data && data.phase !== "disabled"
      ? `g${data.desired_generation} → g${data.observed_generation}`
      : "no kernel state is managed";

  return (
    <Tooltip label={tooltip}>
      <Badge variant="dot" color={color}>
        {label}
      </Badge>
    </Tooltip>
  );
}

export default function App() {
  // In the URL hash, so a reload keeps its place and a dashboard notice can send the operator
  // to the detail behind it instead of describing where to look for it.
  const [route, go] = useRoute();
  // Set by any 401 and cleared only by a successful login — never derived from a query's error,
  // which TanStack resets on every refetch. Unmounting the app here also stops all polling.
  const locked = useLocked();
  if (locked) return <PasskeyLogin />;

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
              <HealthBadge />
            </Group>
            <Group gap="lg" wrap="nowrap">
              {/* Phones get the health badge instead; the dashboard shows throughput too. */}
              <Group visibleFrom="xs">
                <ThroughputPill />
              </Group>
              <ColorSchemeToggle />
            </Group>
          </Group>
        </Container>
      </AppShell.Header>

      <AppShell.Main>
        <Container size="lg">
          <Tabs
            value={route.tab}
            onChange={(t) => t && go(t as Tab)}
            keepMounted={false}
          >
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
              <Tabs.Tab value="system" leftSection={<IconServerCog size={16} />}>
                System
              </Tabs.Tab>
              <Tabs.Tab value="config" leftSection={<IconSettings size={16} />}>
                Config
              </Tabs.Tab>
            </Tabs.List>

            <Tabs.Panel value="dashboard">
              <Stack gap="lg">
                <GatewayStatus onShowSystem={() => go("system")} />
                <Overview />
                <Devices />
                <Activity />
              </Stack>
            </Tabs.Panel>

            <Tabs.Panel value="rules">
              <Rules
                lookup={{
                  domain: route.params.get("domain") ?? undefined,
                  ip: route.params.get("ip") ?? undefined,
                }}
                onLookup={(t) => go("rules", t)}
              />
            </Tabs.Panel>

            <Tabs.Panel value="system">
              <System />
            </Tabs.Panel>

            {/* Kept mounted so switching tabs does not throw away an unsaved draft. */}
            <Tabs.Panel value="config" keepMounted>
              <ConfigTab />
            </Tabs.Panel>
          </Tabs>
        </Container>
      </AppShell.Main>
    </AppShell>
  );
}
