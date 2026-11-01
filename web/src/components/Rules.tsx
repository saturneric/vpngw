import { useEffect, useMemo, useState } from "react";
import {
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Pagination,
  Select,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useDebouncedValue } from "@mantine/hooks";
import { IconLock, IconRoute, IconSearch, IconWorld } from "@tabler/icons-react";
import { useLookup, useRules } from "../lib/hooks";
import {
  originLabel,
  type Lookup,
  type Precedence,
  type RuleEntry,
  type RuleOrigin,
} from "../lib/api";
import { Hint } from "./Hint";

/** A lookup target, as carried in the URL (`#rules?domain=…&ip=…`). */
export type LookupTarget = { domain?: string; ip?: string };

const PAGE = 50;

/** Egress pill: direct (no VPN) reads distinct from a tunnel. */
function EgressBadge({ to }: { to: string }) {
  return (
    <Badge
      variant="light"
      color={to === "direct" ? "orange" : "teal"}
      size="sm"
      leftSection={to === "direct" ? <IconWorld size={11} /> : <IconLock size={11} />}
    >
      {to}
    </Badge>
  );
}

/** Where a matcher came from: hand-written config (blue) or a rule-set (grape). */
function OriginBadges({ origin }: { origin: RuleOrigin[] }) {
  if (origin.length === 0)
    return (
      <Text size="xs" c="dimmed">
        —
      </Text>
    );
  return (
    <Group gap={4}>
      {origin.map((o, i) => (
        <Badge key={i} size="xs" variant="light" color={o.source === "config" ? "blue" : "grape"}>
          {originLabel(o)}
        </Badge>
      ))}
    </Group>
  );
}

const PRECEDENCE_HELP: Record<Precedence, string> = {
  "last-write-wins":
    "Packet layer: every set containing the address fires, and the last one to write the mark decides. This is how a direct carve-out beats an upstream one.",
  "most-specific-wins":
    "Domain layer: the longest matching domain suffix decides, whichever egress it belongs to, so mask.icloud.com can override icloud.com. Equally specific suffixes go direct first. Keywords and regexes apply only when no suffix matches, first match winning.",
};

/** The order column, labelled honestly.
 *
 *  Not "priority" — the daemon has no global rule priority, and the two layers resolve
 *  competition in opposite directions. Showing one number without saying which rule applies to
 *  it would be worse than showing nothing. */
function OrderCell({ entry }: { entry: RuleEntry }) {
  return (
    <Hint label={PRECEDENCE_HELP[entry.precedence]}>
      <Group gap={4} wrap="nowrap">
        <Text size="xs" ff="monospace">
          {entry.evaluation_order}
        </Text>
        <Text size="xs" c="dimmed">
          {entry.precedence === "last-write-wins" ? "last wins" : "most specific"}
        </Text>
      </Group>
    </Hint>
  );
}

const from = (o: RuleOrigin[]) =>
  o.length === 0 ? null : <> from <b>{o.map(originLabel).join(", ")}</b></>;

/** The domain answer as one sentence: what won, where it came from, and what it beat. */
function DomainVerdict({ d }: { d: NonNullable<Lookup["domain"]> }) {
  const w = d.matches.find((m) => m.winner);
  if (!w)
    return (
      <Text size="sm">
        No rule matches <b>{d.domain}</b>, so it takes the default egress{" "}
        <EgressBadge to={d.egress} />.
      </Text>
    );
  const how =
    w.kind === "domain" ? "suffix" : w.kind === "keyword" ? "keyword" : "pattern";
  const beaten = d.matches.filter((m) => !m.winner && m.egress !== w.egress);
  return (
    <Text size="sm">
      <b>{d.domain}</b> goes <EgressBadge to={d.egress} /> because it matches the {how}{" "}
      <Code>{w.match}</Code>
      {from(w.origin)}.
      {beaten.length > 0 && (
        <>
          {" "}
          That overrides{" "}
          {beaten.map((m, i) => (
            <span key={`${m.match}-${m.egress}`}>
              {i > 0 && ", "}
              <Code>{m.match}</Code> → {m.egress}
              {from(m.origin)}
            </span>
          ))}
          {w.kind === "domain" ? " — the most specific suffix wins." : "."}
        </>
      )}
    </Text>
  );
}

/** Why the packet layer chose what it chose, in words. */
function reasonText(ip: NonNullable<Lookup["ip"]>): React.ReactNode {
  const r = ip.reason;
  switch (r.reason) {
    case "static_set":
      return <>it is in the configured address set <Code>{String(r.detail)}</Code></>;
    case "dynamic_set":
      return (
        <>
          the resolver added it to <Code>{String(r.detail)}</Code> after answering a DNS query
          for a steered name
        </>
      );
    case "unmatched":
      return <>it is in no steering set, so it takes the default egress</>;
    case "ct_pinned":
    case "ct_pinned_default":
      return <>an existing connection keeps the route it started on</>;
    case "stale_mark":
      return <>it carried a mark no current egress owns, so it was classified afresh</>;
    case "local_address":
      return <>it is one of the gateway's own addresses</>;
    case "martian":
      return <>the kernel never forwards this kind of address</>;
    case "dns_intercept":
      return <>DNS is intercepted and answered by the gateway's resolver</>;
  }
}

/** The packet answer as one sentence, with the kill-switch said out loud when it applies. */
function IpVerdict({ ip }: { ip: NonNullable<Lookup["ip"]> }) {
  const d = ip.disposition.disposition;
  if (d === "dropped")
    return (
      <Alert color="red" variant="light" title="Would be dropped by the kill-switch">
        Traffic to <b>{ip.ip}</b> would head for the uplink without permission to, so the
        kill-switch drops it rather than let it leave outside the VPN.
      </Alert>
    );
  if (d === "local" || d === "unroutable" || d === "redirected")
    return (
      <Text size="sm">
        <b>{ip.ip}</b> is not forwarded: {reasonText(ip)}.
      </Text>
    );
  return (
    <Text size="sm">
      <b>{ip.ip}</b> goes <EgressBadge to={ip.egress} />
      {ip.oif ? (
        <>
          {" "}
          (out of <Code>{ip.oif}</Code>)
        </>
      ) : null}{" "}
      because {reasonText(ip)}.
    </Text>
  );
}

/** "Why would this destination take this route?" — answered by the production matchers. */
function LookupPanel({
  target,
  onAsk,
}: {
  target: LookupTarget;
  onAsk: (t: LookupTarget) => void;
}) {
  // The question asked is the one in the URL, so a lookup can be linked to, survives a reload,
  // and can be opened from another view. The inputs follow it when it changes from outside.
  const [domain, setDomain] = useState(target.domain ?? "");
  const [ip, setIp] = useState(target.ip ?? "");
  useEffect(() => {
    setDomain(target.domain ?? "");
    setIp(target.ip ?? "");
  }, [target.domain, target.ip]);

  const asked = target.domain || target.ip ? target : null;
  const { data, isFetching, error } = useLookup(asked ?? {}, asked !== null);

  const ask = () => onAsk({ domain: domain.trim() || undefined, ip: ip.trim() || undefined });

  return (
    <Card withBorder radius="md" padding="md">
      <Title order={3} size="h5">
        Where would this go?
      </Title>
      <Text size="xs" c="dimmed" mb="sm">
        Answered by the gateway's own matchers. Names and addresses are matched separately —
        give both to check they agree.
      </Text>
      <Group align="flex-end" gap="sm" mb="md">
        <TextInput
          label="Domain"
          placeholder="example.com"
          value={domain}
          onChange={(e) => setDomain(e.currentTarget.value)}
          style={{ flex: 1 }}
        />
        <TextInput
          label="IP address"
          placeholder="8.8.8.8"
          value={ip}
          onChange={(e) => setIp(e.currentTarget.value)}
          style={{ flex: 1 }}
        />
        <Button
          leftSection={<IconRoute size={16} />}
          onClick={ask}
          disabled={!domain.trim() && !ip.trim()}
          loading={isFetching}
        >
          Look up
        </Button>
      </Group>

      {error ? (
        <Alert color="red" variant="light">
          {(error as Error).message}
        </Alert>
      ) : null}

      {data && (
        <Stack gap="sm">
          {data.agree === false && (
            <Alert color="yellow" variant="light" title="The two layers disagree">
              The name steers to <b>{data.domain?.egress}</b>, but that address is already
              matched to <b>{data.ip?.egress}</b> at the packet layer. Whichever wrote the mark
              last is what a real packet follows.
            </Alert>
          )}
          {data.domain && (
            <Stack gap={6}>
              <DomainVerdict d={data.domain} />
              {data.domain.matches.length > 0 && (
                <Table.ScrollContainer minWidth={480}>
                  <Table withTableBorder fz="xs">
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>Order</Table.Th>
                        <Table.Th>Kind</Table.Th>
                        <Table.Th>Matcher</Table.Th>
                        <Table.Th>Source</Table.Th>
                        <Table.Th>Egress</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {data.domain.matches.map((m) => (
                        <Table.Tr key={`${m.evaluation_order}-${m.match}`}>
                          <Table.Td>
                            <Text size="xs" ff="monospace">
                              {m.evaluation_order}
                            </Text>
                          </Table.Td>
                          <Table.Td>
                            <Text size="xs">{m.kind}</Text>
                          </Table.Td>
                          <Table.Td>
                            <Code>{m.match}</Code>
                          </Table.Td>
                          <Table.Td>
                            <OriginBadges origin={m.origin} />
                          </Table.Td>
                          <Table.Td>
                            <Group gap={6}>
                              <EgressBadge to={m.egress} />
                              {m.winner && (
                                <Badge size="xs" variant="filled">
                                  winner
                                </Badge>
                              )}
                            </Group>
                          </Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                </Table.ScrollContainer>
              )}
            </Stack>
          )}

          {data.ip && (
            <Stack gap={6}>
              <IpVerdict ip={data.ip} />
              <Text size="xs" c="dimmed">
                mark 0x{data.ip.mark.toString(16)} · table {data.ip.table} · every matching set
                fires and the last one listed decides
              </Text>
              {data.ip.matches.length > 0 && (
                <Table.ScrollContainer minWidth={420}>
                  <Table withTableBorder fz="xs">
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>Order</Table.Th>
                        <Table.Th>Set</Table.Th>
                        <Table.Th>Prefix</Table.Th>
                        <Table.Th>Egress</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {data.ip.matches.map((m, i) => (
                        <Table.Tr key={m.set + m.prefix}>
                          <Table.Td>
                            <Text size="xs" ff="monospace">
                              {m.order}
                            </Text>
                          </Table.Td>
                          <Table.Td>
                            <Group gap={4}>
                              <Code>{m.set}</Code>
                              {m.dynamic && (
                                <Badge size="xs" variant="outline">
                                  resolver
                                </Badge>
                              )}
                            </Group>
                          </Table.Td>
                          <Table.Td>
                            <Code>{m.prefix}</Code>
                          </Table.Td>
                          <Table.Td>
                            <Group gap={6}>
                              <EgressBadge to={m.target} />
                              {/* The last hit wins here, not the first. */}
                              {i === data.ip!.matches.length - 1 && (
                                <Badge size="xs" variant="filled">
                                  winner
                                </Badge>
                              )}
                            </Group>
                          </Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                </Table.ScrollContainer>
              )}
            </Stack>
          )}

          {!data.domain && !data.ip && (
            <Text size="sm" c="dimmed">
              No answer: with <Code>--no-kernel</Code> there is no compiled plan, so the packet
              layer has nothing to say.
            </Text>
          )}
        </Stack>
      )}
    </Card>
  );
}

/** The compiled routing table: what the daemon matches on, where each matcher came from, and
 *  the order its layer evaluates it in. */
export function Rules({
  lookup,
  onLookup,
}: {
  lookup: LookupTarget;
  onLookup: (t: LookupTarget) => void;
}) {
  const [search, setSearch] = useState("");
  const [debounced] = useDebouncedValue(search, 250);
  const [action, setAction] = useState<string | null>(null);
  const [origin, setOrigin] = useState<string | null>(null);
  const [kind, setKind] = useState<string | null>(null);
  const [page, setPage] = useState(1);

  const filter = useMemo(
    () => ({
      q: debounced || undefined,
      action: action ?? undefined,
      origin: origin ?? undefined,
      kind: kind ?? undefined,
      offset: (page - 1) * PAGE,
      limit: PAGE,
    }),
    [debounced, action, origin, kind, page],
  );

  const { data, isLoading, error } = useRules(filter);
  const pages = data ? Math.max(1, Math.ceil(data.matched / data.limit)) : 1;

  return (
    <Stack gap="lg">
      <LookupPanel target={lookup} onAsk={onLookup} />

      <Card withBorder radius="md" padding="md">
        <Group justify="space-between" mb="xs">
          <Title order={3} size="h5">
            Compiled rules
          </Title>
          {data && (
            <Group gap="xs">
              <Badge variant="light" size="sm">
                generation {data.generation}
              </Badge>
              {/* The dynamic half moves on every DNS answer, so it carries its own counter — a
                  reader can see which of the two changed between requests. */}
              <Hint label="Resolver-learned steering changes independently of the plan generation.">
                <Badge variant="outline" size="sm">
                  steer rev {data.dynamic_revision}
                </Badge>
              </Hint>
            </Group>
          )}
        </Group>
        <Text size="xs" c="dimmed" mb="md">
          Anything unmatched goes <b>{data?.default_egress ?? "—"}</b>
          {data?.uplink ? ` · uplink ${data.uplink}` : ""}. Tap an order cell for how each layer
          decides between overlapping rules.
        </Text>

        <Group gap="sm" mb="md" align="flex-end">
          <TextInput
            placeholder="Filter matchers…"
            leftSection={<IconSearch size={16} />}
            value={search}
            onChange={(e) => {
              setSearch(e.currentTarget.value);
              setPage(1);
            }}
            style={{ flex: 1 }}
          />
          <Select
            placeholder="Any egress"
            aria-label="Filter by egress"
            clearable
            data={data?.actions ?? []}
            value={action}
            onChange={(v) => {
              setAction(v);
              setPage(1);
            }}
            w={150}
          />
          <Select
            placeholder="Any origin"
            aria-label="Filter by origin"
            clearable
            data={data?.origins ?? []}
            value={origin}
            onChange={(v) => {
              setOrigin(v);
              setPage(1);
            }}
            w={170}
          />
          <Select
            placeholder="Any kind"
            aria-label="Filter by kind"
            clearable
            data={["domain", "keyword", "regex", "cidr"]}
            value={kind}
            onChange={(v) => {
              setKind(v);
              setPage(1);
            }}
            w={140}
          />
        </Group>

        {error ? (
          <Alert color="red" variant="light">
            {(error as Error).message}
          </Alert>
        ) : null}

        {data && (
          <Text size="xs" c="dimmed" mb="xs">
            {/* The real totals. The previous view rendered a fixed cap and could not say how
                many a filter actually matched. */}
            {data.matched.toLocaleString()} matching of {data.total.toLocaleString()} total
          </Text>
        )}

        <Table.ScrollContainer minWidth={640}>
          <Table striped highlightOnHover>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Matcher</Table.Th>
                <Table.Th>Kind</Table.Th>
                <Table.Th>Egress</Table.Th>
                <Table.Th>Origin</Table.Th>
                <Table.Th>Order</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {(data?.rules ?? []).map((e) => (
                <Table.Tr key={e.id}>
                  <Table.Td>
                    <Code>{e.match}</Code>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs">{e.kind}</Text>
                  </Table.Td>
                  <Table.Td>
                    <EgressBadge to={e.action} />
                  </Table.Td>
                  <Table.Td>
                    <OriginBadges origin={e.origin} />
                  </Table.Td>
                  <Table.Td>
                    <OrderCell entry={e} />
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>

        {!isLoading && (data?.rules.length ?? 0) === 0 && (
          <Text size="sm" c="dimmed" mt="md">
            Nothing matches those filters.
          </Text>
        )}

        {pages > 1 && (
          <Group justify="center" mt="md">
            <Pagination value={page} onChange={setPage} total={pages} size="sm" />
          </Group>
        )}
      </Card>
    </Stack>
  );
}
