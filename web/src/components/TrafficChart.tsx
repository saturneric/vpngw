import { useMemo, useState } from "react";
import { Box, Group, Text } from "@mantine/core";
import { useElementSize } from "@mantine/hooks";
import { rate } from "../lib/format";

const H = 160;
const PAD = { top: 8, right: 8, bottom: 18, left: 8 };

/** A tidy upper bound for the y axis, so the scale label reads as a round number. */
function niceMax(v: number): number {
  if (v <= 0) return 1024;
  const p = 1024 ** Math.floor(Math.log(v) / Math.log(1024));
  const n = v / p;
  const step = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000].find((s) => n <= s) ?? 1024;
  return step * p;
}

function path(xs: number[], ys: number[], close: number | null): string {
  if (xs.length === 0) return "";
  let d = `M${xs[0]},${ys[0]}`;
  for (let i = 1; i < xs.length; i++) d += `L${xs[i]},${ys[i]}`;
  if (close !== null) d += `L${xs[xs.length - 1]},${close}L${xs[0]},${close}Z`;
  return d;
}

const time = (ts: number, withSeconds: boolean) =>
  new Date(ts * 1000).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    ...(withSeconds ? { second: "2-digit" } : {}),
  });

/**
 * Download (filled) and upload (line) over time, with a hover/tap readout.
 *
 * Hand-drawn SVG rather than a charting library: two series and a crosshair do not justify the
 * bundle weight, and the colours come straight from the theme's variables, so it follows dark
 * mode with nothing extra.
 */
export function TrafficChart({
  ts,
  up,
  down,
  step,
}: {
  ts: number[];
  up: number[];
  down: number[];
  step: number;
}) {
  const { ref, width } = useElementSize();
  const [hover, setHover] = useState<number | null>(null);

  const geom = useMemo(() => {
    const w = Math.max(1, width - PAD.left - PAD.right);
    const h = H - PAD.top - PAD.bottom;
    const max = niceMax(Math.max(0, ...up, ...down));
    const n = ts.length;
    const x = (i: number) => PAD.left + (n <= 1 ? w : (i / (n - 1)) * w);
    const y = (v: number) => PAD.top + h - (v / max) * h;
    const xs = ts.map((_, i) => x(i));
    return {
      max,
      xs,
      base: PAD.top + h,
      down: path(xs, down.map(y), PAD.top + h),
      up: path(xs, up.map(y), null),
    };
  }, [ts, up, down, width]);

  const at = hover ?? ts.length - 1;
  const pick = (clientX: number, el: SVGSVGElement) => {
    if (ts.length === 0) return;
    const r = el.getBoundingClientRect();
    const frac = (clientX - r.left - PAD.left) / Math.max(1, r.width - PAD.left - PAD.right);
    setHover(Math.max(0, Math.min(ts.length - 1, Math.round(frac * (ts.length - 1)))));
  };

  return (
    <Box ref={ref}>
      <Group justify="space-between" mb={4} wrap="nowrap">
        <Group gap="md" wrap="nowrap">
          <Text size="xs" c="blue" fw={600}>
            ↓ {rate(down[at] ?? 0)}
          </Text>
          <Text size="xs" c="teal" fw={600}>
            ↑ {rate(up[at] ?? 0)}
          </Text>
        </Group>
        <Text size="xs" c="dimmed">
          {ts.length > 0 ? (hover === null ? "now" : time(ts[at], step < 60)) : ""}
        </Text>
      </Group>
      {width > 0 && (
        <svg
          width={width}
          height={H}
          role="img"
          aria-label={`Throughput chart, peak scale ${rate(geom.max)}`}
          onPointerMove={(e) => pick(e.clientX, e.currentTarget)}
          onPointerDown={(e) => pick(e.clientX, e.currentTarget)}
          onPointerLeave={() => setHover(null)}
          style={{ display: "block", touchAction: "pan-y" }}
        >
          <line
            x1={PAD.left}
            x2={width - PAD.right}
            y1={PAD.top}
            y2={PAD.top}
            stroke="var(--mantine-color-default-border)"
            strokeDasharray="3 3"
          />
          <line
            x1={PAD.left}
            x2={width - PAD.right}
            y1={geom.base}
            y2={geom.base}
            stroke="var(--mantine-color-default-border)"
          />
          <path d={geom.down} fill="var(--mantine-color-blue-light)" stroke="var(--mantine-color-blue-5)" strokeWidth={1.5} />
          <path d={geom.up} fill="none" stroke="var(--mantine-color-teal-5)" strokeWidth={1.5} />
          {hover !== null && (
            <line
              x1={geom.xs[hover]}
              x2={geom.xs[hover]}
              y1={PAD.top}
              y2={geom.base}
              stroke="var(--mantine-color-dimmed)"
            />
          )}
          <text x={PAD.left + 2} y={PAD.top + 11} fontSize={10} fill="var(--mantine-color-dimmed)">
            {rate(geom.max)}
          </text>
          {ts.length > 1 && (
            <>
              <text x={PAD.left} y={H - 4} fontSize={10} fill="var(--mantine-color-dimmed)">
                {time(ts[0], false)}
              </text>
              <text
                x={width - PAD.right}
                y={H - 4}
                fontSize={10}
                textAnchor="end"
                fill="var(--mantine-color-dimmed)"
              >
                {time(ts[ts.length - 1], false)}
              </text>
            </>
          )}
        </svg>
      )}
      {ts.length === 0 && (
        <Text size="sm" c="dimmed" ta="center" py="xl">
          No samples yet — history starts when the daemon does.
        </Text>
      )}
    </Box>
  );
}

/** A tiny unlabelled trend line for a table row: total (up + down) throughput. */
export function Sparkline({
  points,
  width = 72,
  height = 20,
}: {
  points: [number, number][];
  width?: number;
  height?: number;
}) {
  if (points.length < 2) return null;
  const totals = points.map(([u, d]) => u + d);
  const max = Math.max(1, ...totals);
  const xs = totals.map((_, i) => (i / (totals.length - 1)) * width);
  const ys = totals.map((v) => height - 1 - (v / max) * (height - 2));
  return (
    <svg width={width} height={height} aria-hidden style={{ display: "block" }}>
      <path d={path(xs, ys, height)} fill="var(--mantine-color-blue-light)" stroke="none" />
      <path d={path(xs, ys, null)} fill="none" stroke="var(--mantine-color-blue-5)" strokeWidth={1} />
    </svg>
  );
}
