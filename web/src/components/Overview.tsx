import { SimpleGrid } from "@mantine/core";
import { Stat } from "./Stat";
import { usePeers, useStatus, useTraffic, useWgStats } from "../lib/hooks";
import { isOnline, rate } from "../lib/format";

/** At-a-glance dashboard: are devices connected, what's flowing, where does it egress. */
export function Overview() {
  const { data: status, isLoading } = useStatus();
  const { data: peers } = usePeers();
  const { data: stats } = useWgStats();
  const { data: traffic } = useTraffic();

  const online = (stats ?? []).filter((s) => isOnline(s.last_handshake_secs)).length;
  const total = peers?.length ?? status?.peers_total ?? 0;
  // Every gateway has the direct path plus each configured upstream tunnel.
  const egressCount = (status?.upstreams?.length ?? 0) + 1;

  return (
    <SimpleGrid cols={{ base: 2, sm: 4 }} spacing="md">
      <Stat
        label="Devices online"
        value={online}
        hint={`of ${total}`}
        loading={isLoading}
      />
      <Stat
        label="Default egress"
        value={status?.default_egress ?? "—"}
        hint={egressCount > 1 ? `${egressCount} egresses` : status?.uplink}
        loading={isLoading}
      />
      <Stat
        label="Download"
        value={rate(traffic?.down_bps ?? 0)}
        loading={isLoading}
      />
      <Stat
        label="Upload"
        value={rate(traffic?.up_bps ?? 0)}
        loading={isLoading}
      />
    </SimpleGrid>
  );
}
