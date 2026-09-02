import type { Drift, Planes, Subsystem } from "./api";

/** The order the controller applies subsystems in, and why it is that order.
 *
 *  Copied from `src/controller/diff.rs`. It is not alphabetical or arbitrary: the firewall goes
 *  in before anything can forward, and the client device comes last, so a half-converged gateway
 *  drops traffic rather than leaking it. Showing the rows in any other order would misrepresent
 *  the one property the design is built around. */
export interface ActorSpec {
  id: Subsystem | "resolver";
  label: string;
  /** Which observed plane speaks for this actor, if any. */
  plane: keyof Planes | null;
  why: string;
}

export const ACTOR_ORDER: ActorSpec[] = [
  {
    id: "firewall",
    label: "Firewall",
    plane: "firewall",
    why: "Installed first, so a half-converged gateway drops client traffic rather than leaking it.",
  },
  {
    id: "routing",
    label: "Routing",
    plane: "routing",
    why: "Policy rules: which table each marked flow is looked up in.",
  },
  {
    id: "egress_routes",
    label: "Egress routes",
    // No plane of its own. `planes.routing` covers the policy rules; borrowing it here would be
    // reporting a reading that was never taken.
    plane: null,
    why: "Performed by the routing actor but ordered after the upstream, because a route cannot point at an interface that does not exist yet.",
  },
  {
    id: "upstream",
    label: "Upstream",
    plane: "traffic",
    why: "The provider tunnels.",
  },
  {
    id: "device",
    label: "Device",
    plane: "device",
    why: "wg0 is created last, which is what closes the cold-start leak window.",
  },
  {
    id: "resolver",
    label: "Resolver",
    plane: "resolver",
    why: "Published once its sockets are bound. Not reconciled, so it has no drift of its own.",
  },
];

/** Drift belonging to one actor. The attribution is the daemon's — `Drift::subsystem()` is an
 *  exhaustive match, so a new variant cannot silently fall through to "unknown". */
export function driftFor(drift: Drift[], id: ActorSpec["id"]): Drift[] {
  return drift.filter((d) => d.subsystem === id);
}

/** Anything whose subsystem this build does not recognise.
 *
 *  Surfaced rather than dropped: a newer daemon introducing a subsystem must show up as
 *  something an operator can see, not vanish from the list because the UI had no row for it. */
export function unclassified(drift: Drift[]): Drift[] {
  const known = new Set<string>(ACTOR_ORDER.map((a) => a.id));
  return drift.filter((d) => !known.has(d.subsystem));
}

export type Health = "ok" | "bad" | "unknown";

/** An actor's state, derived only from real readings.
 *
 *  Green means the last kernel observation said so and nothing is outstanding. Before any
 *  observation exists, or when no kernel is being managed, the answer is "unknown" — never a
 *  reassuring colour the daemon has not earned. */
export function health(
  spec: ActorSpec,
  planes: Planes | null,
  drift: Drift[],
  failures: number,
): Health {
  if (!planes) return "unknown";
  if (spec.plane === null) return drift.length === 0 ? "ok" : "bad";
  if (!planes[spec.plane]) return "bad";
  return drift.length === 0 && failures === 0 ? "ok" : "bad";
}
