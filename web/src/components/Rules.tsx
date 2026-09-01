import { useMemo, useState } from "react";
import {
  Accordion,
  Badge,
  Card,
  Code,
  Group,
  ScrollArea,
  SegmentedControl,
  Skeleton,
  Stack,
  Text,
  TextInput,
  Title,
  Tooltip,
} from "@mantine/core";
import { IconSearch } from "@tabler/icons-react";
import { useRules } from "../lib/hooks";
import type { RoutingRule } from "../lib/api";

// Matcher lists can run to tens of thousands of entries once `.srs` rule-sets are merged in,
// so filter over the full array but only ever mount this many rows.
const RENDER_CAP = 500;

/** Egress pill, matching the Activity view: direct (no VPN) reads distinct from a tunnel. */
function EgressBadge({ to }: { to: string }) {
  const direct = to === "direct";
  return (
    <Badge variant="light" color={direct ? "orange" : "teal"} size="sm">
      {to}
    </Badge>
  );
}

type Category = { key: string; label: string; items: string[] };

function ruleCategories(rule: RoutingRule): Category[] {
  return [
    { key: "domains", label: "Domains", items: rule.domains },
    { key: "cidrs", label: "CIDRs", items: rule.cidrs },
    { key: "domain_keywords", label: "Keywords", items: rule.domain_keywords },
    { key: "domain_regexes", label: "Regexes", items: rule.domain_regexes },
  ].filter((c) => c.items.length > 0);
}

/** `…/geosite-openai.srs` -> `geosite-openai`. */
function ruleSetName(url: string): string {
  return (url.split("/").pop() ?? url).replace(/\.srs$/i, "");
}

/** The expandable body of one rule: its rule-sets plus a filterable browser over each
 *  matcher category (domains / CIDRs / keywords / regexes). */
function MatcherBrowser({ rule }: { rule: RoutingRule }) {
  const categories = ruleCategories(rule);
  const [active, setActive] = useState(categories[0]?.key ?? "");
  const [query, setQuery] = useState("");

  const current = categories.find((c) => c.key === active) ?? categories[0];

  const filtered = useMemo(() => {
    if (!current) return [];
    const q = query.trim().toLowerCase();
    return q ? current.items.filter((s) => s.toLowerCase().includes(q)) : current.items;
  }, [current, query]);

  if (categories.length === 0 && rule.rule_sets.length === 0) {
    return (
      <Text c="dimmed" size="sm">
        This rule has no matchers.
      </Text>
    );
  }

  return (
    <Stack gap="sm">
      {rule.rule_sets.length > 0 && (
        <div>
          <Text size="xs" c="dimmed" tt="uppercase" fw={600} mb={4}>
            Rule-sets
          </Text>
          <Group gap={6}>
            {rule.rule_sets.map((rs) => (
              <Tooltip key={rs.url} label={rs.url} multiline maw={440}>
                <Badge
                  variant="outline"
                  color="grape"
                  size="sm"
                  style={{ textTransform: "none" }}
                >
                  {ruleSetName(rs.url)} · {rs.refresh_hours}h
                </Badge>
              </Tooltip>
            ))}
          </Group>
        </div>
      )}

      {current && (
        <>
          <SegmentedControl
            size="xs"
            value={current.key}
            onChange={(v) => {
              setActive(v);
              setQuery("");
            }}
            data={categories.map((c) => ({
              value: c.key,
              label: `${c.label} (${c.items.length.toLocaleString()})`,
            }))}
          />
          <TextInput
            size="xs"
            placeholder={`Filter ${current.label.toLowerCase()}…`}
            leftSection={<IconSearch size={14} />}
            value={query}
            onChange={(e) => setQuery(e.currentTarget.value)}
          />
          <ScrollArea.Autosize mah={260} type="auto">
            {filtered.length === 0 ? (
              <Text size="sm" c="dimmed">
                No {current.label.toLowerCase()} match your filter.
              </Text>
            ) : (
              <Group gap={6}>
                {filtered.slice(0, RENDER_CAP).map((item, i) => (
                  <Code key={`${item}-${i}`}>{item}</Code>
                ))}
              </Group>
            )}
          </ScrollArea.Autosize>
          <Text size="xs" c="dimmed">
            {filtered.length > RENDER_CAP
              ? `Showing first ${RENDER_CAP.toLocaleString()} of ${filtered.length.toLocaleString()} — filter to narrow`
              : `${filtered.length.toLocaleString()} of ${current.items.length.toLocaleString()}`}
          </Text>
        </>
      )}
    </Stack>
  );
}

/** The effective routing table: the default egress and every destination carve-out, with
 *  each rule's matchers (hand-listed plus everything merged from its `.srs` rule-sets). */
export function Rules() {
  const { data, isLoading } = useRules();
  const rules = data?.rules ?? [];

  return (
    <Card withBorder padding="lg" radius="md">
      <Group justify="space-between" mb="md">
        <Title order={2} size="h4">
          Routing rules
        </Title>
        {data && (
          <Group gap="xs">
            <Badge variant="light" color="gray" style={{ textTransform: "none" }}>
              default → {data.default_egress}
            </Badge>
            <Badge variant="light" color="gray" style={{ textTransform: "none" }}>
              uplink {data.uplink}
            </Badge>
          </Group>
        )}
      </Group>

      {isLoading ? (
        <Skeleton height={160} />
      ) : rules.length === 0 ? (
        <Text c="dimmed" ta="center" py="xl">
          No carve-outs configured — all traffic takes the default egress.
        </Text>
      ) : (
        <Accordion multiple variant="separated">
          {rules.map((rule, i) => {
            const matchers =
              rule.cidrs.length +
              rule.domains.length +
              rule.domain_keywords.length +
              rule.domain_regexes.length;
            return (
              <Accordion.Item key={i} value={`rule-${i}`}>
                <Accordion.Control>
                  <Group gap="sm" wrap="nowrap">
                    <EgressBadge to={rule.to} />
                    <Text size="sm" c="dimmed">
                      {matchers.toLocaleString()} matcher{matchers === 1 ? "" : "s"}
                      {rule.rule_sets.length > 0 &&
                        ` · ${rule.rule_sets.length} rule-set${
                          rule.rule_sets.length === 1 ? "" : "s"
                        }`}
                    </Text>
                  </Group>
                </Accordion.Control>
                <Accordion.Panel>
                  <MatcherBrowser rule={rule} />
                </Accordion.Panel>
              </Accordion.Item>
            );
          })}
        </Accordion>
      )}
    </Card>
  );
}
