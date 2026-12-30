/**
 * Pure predicates on a client row, with no imports: what kind of client it
 * is. They live apart from `client-resolution.ts` so that code which needs
 * only them, such as the client display rules (#915), reaches neither the
 * CIMD fetch with its egress client nor the repositories client resolution
 * reads: the route manifest (#495) follows imports, and a role would
 * otherwise load an egress client it never calls.
 */

/** True iff the resolved client originated from a CIMD metadata document. */
export function isCimdClient(client: {
  metadata: Record<string, unknown> | null;
}): boolean {
  return client.metadata?.['registrationType'] === 'cimd';
}

/**
 * True iff the client is classified as an autonomous AI agent (ADR-007 §2).
 * A thin, intention-revealing accessor for the `is_agent` column so later
 * agent-native gating reads `isAgentClient(client)` rather than poking the
 * raw field. Nothing gates on it yet.
 *
 * Fail-closed by design: returns true ONLY for a strict `isAgent === true`,
 * so a missing / null / undefined field (e.g. a partially-shaped object that
 * omits the flag) reads as NOT an agent rather than throwing. This is the safe default for a
 * classification gate. It does NOT make `is_agent` trustworthy — the value is
 * self-asserted client input (see the schema column note); downstream gating
 * must still verify rather than trust, and the escalation risk is a client
 * *omitting* the flag, which this accessor treats as non-agent.
 */
export function isAgentClient(
  client: { isAgent?: boolean } | null | undefined
): boolean {
  return client?.isAgent === true;
}
