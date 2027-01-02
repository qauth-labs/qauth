import { isDeepStrictEqual } from 'node:util';

import type { AgentRights } from '@qauth-labs/shared-validation';

import type { RenderedField } from '../../helpers/admin-operations';
import {
  CLIENT_FIELDS,
  type ClientFieldName,
  type ClientFieldProblem,
  declinesDpopDefault,
  reviewedClientFields,
  reviewedState,
} from './fields';
import type { AdminClient } from './representation';

/**
 * THE LINES AN APPROVER IS SHOWN OF A CLIENT CHANGE (#632): every change in
 * full, or no approval at all.
 *
 * An approver sees only the display the approval stored (#901), and the
 * display cuts a longer value to `…` (`admin/approvals/display.ts`). A cut
 * value could hide what the change writes: the third redirect URI behind a
 * padded second one. So a list is shown one entry per line, each one added
 * or removed, a key set one key per line, and a change that would need more
 * lines than the display holds, or a value longer than one line shows, is
 * refused before it is filed: an update in its state check (422), a
 * registration by its body schema (400). The renderers draw the same lines.
 *
 * Kept apart from `./operations.ts` so the route schemas can use it too; it
 * imports no value from the registry or the approval engine, which import
 * the operations.
 */

/**
 * The longest value a line shows in full: the display's cap
 * (`DISPLAY_LIMITS.value`, 1000 code points), with every code point outside
 * printable ASCII counted as the longest escape the display may write for it.
 */
const LINE_VALUE_MAX = 1000;
/** The display's cap on the lines of one approval (`DISPLAY_LIMITS.fields`). */
export const LINES_MAX = 50;
/** The length the display may give one code point it escapes (`\u{10ffff}`). */
const LONGEST_ESCAPE = 10;

/** The most characters the display may write for `character`, one code point. */
function shownLength(character: string): number {
  const code = character.codePointAt(0) ?? 0;
  if (character === '\\') return 2;
  return code >= 0x20 && code <= 0x7e ? 1 : LONGEST_ESCAPE;
}

/**
 * Whether `text` is shown in full: its longest escaped form fits one line.
 * An import's approval (`admin/imports/approval-fields.ts`, #531) holds its
 * lines to the same rule. `max` is the line's cap: a value's, unless given.
 */
export function fitsLine(text: string, max = LINE_VALUE_MAX): boolean {
  let length = 0;
  for (const character of text) {
    length += shownLength(character);
    if (length > max) return false;
  }
  return true;
}

/** `text` cut into parts that are each shown in full ({@link fitsLine}), in order. */
export function lineParts(text: string): string[] {
  const parts: string[] = [];
  let part = '';
  let length = 0;
  for (const character of text) {
    const more = shownLength(character);
    if (length + more > LINE_VALUE_MAX) {
      parts.push(part);
      part = '';
      length = 0;
    }
    part += character;
    length += more;
  }
  return [...parts, part];
}

/** A value as one line shows it: a string as it is, anything else as JSON. */
export function shownValue(value: unknown): string {
  return typeof value === 'string' ? value : (JSON.stringify(value) ?? 'null');
}

/** The lines of a change, and what keeps them from being shown in full. */
export interface ClientChangeLines {
  readonly fields: readonly RenderedField[];
  readonly problems: readonly ClientFieldProblem[];
}

/** The fields whose value is a list of strings, shown one entry per line. */
const LIST_FIELDS: ReadonlySet<ClientFieldName> = new Set<ClientFieldName>([
  'redirectUris',
  'postLogoutRedirectUris',
  'scopes',
  'clientCredentialsScopes',
  'grantTypes',
  'responseTypes',
  'spawnAllowlist',
  'eventAudiences',
]);

const listOf = (value: unknown): unknown[] =>
  Array.isArray(value) ? value : [];

/** The keys of a key set, or none. */
const keysOf = (value: unknown): unknown[] =>
  typeof value === 'object' &&
  value !== null &&
  Array.isArray((value as { keys?: unknown }).keys)
    ? (value as { keys: unknown[] }).keys
    : [];

/** The entries of `after` not in `before`, by value. */
const missingFrom = (
  from: readonly unknown[],
  entries: readonly unknown[]
): unknown[] =>
  entries.filter(
    (entry) => !from.some((other) => isDeepStrictEqual(entry, other))
  );

/** Collect `fields`, refusing each value that would not be shown in full. */
class LineCollector {
  readonly fields: RenderedField[] = [];
  readonly problems: ClientFieldProblem[] = [];

  add(name: ClientFieldName, field: RenderedField): void {
    const cut = [field.value, field.before].some(
      (text) => text !== undefined && !fitsLine(text)
    );
    if (cut) {
      this.problems.push({
        pointer: `/${name}`,
        message: `${name} holds a value too long to show an approver in full: an approval shows every value whole`,
      });
    }
    this.fields.push(field);
  }

  /** The lines, refused as a whole when there are more than the display holds. */
  done(headerLines: number): ClientChangeLines {
    const problems = [...this.problems];
    if (this.fields.length + headerLines > LINES_MAX) {
      problems.push({
        pointer: '',
        message: `the change needs ${this.fields.length} lines to show an approver, more than ${LINES_MAX - headerLines}: file it as smaller changes, each shown in full`,
      });
    }
    return { fields: this.fields, problems };
  }
}

/**
 * The names of the agent types a change lists, by `client_id`: an approver
 * reads who may be started, and a `client_id` alone may be a UUID.
 */
export type AgentTypeNames = Readonly<Record<string, string>>;

/**
 * An entry of `spawnAllowlist`: its `client_id` with the name of the agent type
 * it is, where both fit one line. The `client_id` is what the list holds, so it
 * comes first and is never left out.
 */
function spawnEntry(entry: unknown, names: AgentTypeNames): string {
  const clientId = shownValue(entry);
  if (!Object.hasOwn(names, clientId))
    return `${clientId} (no agent type of the realm now)`;
  const named = `${clientId} (${names[clientId]})`;
  return fitsLine(named)
    ? named
    : `${clientId} (its name is too long to show here)`;
}

/** One adapter's part of an agent type's rights, or nothing of it. */
function rightsEntry(
  rights: unknown,
  adapter: string
): Partial<AgentRights[string]> | undefined {
  if (typeof rights !== 'object' || rights === null) return undefined;
  const entry = Object.hasOwn(rights, adapter)
    ? (rights as Record<string, unknown>)[adapter]
    : undefined;
  return typeof entry === 'object' && entry !== null ? entry : undefined;
}

/** The bound an entry sets on the places, as a line says it. */
function placesBound(entry: Partial<AgentRights[string]> | undefined): string {
  if (entry === undefined) return 'no right of this adapter';
  if (entry.locations === undefined || entry.locations === null)
    return 'every place';
  return entry.locations.length === 0 ? 'no place' : 'only the places listed';
}

/**
 * The lines of a change of an agent type's rights (ADR-014 §5), adapter by
 * adapter: what the bound on its places becomes, where that changes, then each
 * action and place it loses and gains. An adapter without `locations` has every
 * place, so that bound is a line of its own: no entry says it.
 */
function rightsLines(before: unknown, after: unknown): RenderedField[] {
  const adapters = [
    ...new Set([...Object.keys(before ?? {}), ...Object.keys(after ?? {})]),
  ].sort();
  return adapters.flatMap((adapter) => {
    const was = rightsEntry(before, adapter);
    const now = rightsEntry(after, adapter);
    const label = `registeredRights ${adapter}`;
    const lines: RenderedField[] = [];
    if (placesBound(was) !== placesBound(now)) {
      lines.push({ label, before: placesBound(was), value: placesBound(now) });
    }
    for (const [what, from, to] of [
      ['action', was?.actions, now?.actions],
      ['location', was?.locations, now?.locations],
    ] as const) {
      for (const entry of missingFrom(listOf(to), listOf(from)))
        lines.push({
          label: `${label} ${what} removed`,
          value: shownValue(entry),
        });
      for (const entry of missingFrom(listOf(from), listOf(to)))
        lines.push({
          label: `${label} ${what} added`,
          value: shownValue(entry),
        });
    }
    return lines;
  });
}

/**
 * The one line of a list of an agent type, or of a reporting client, that the
 * change takes away whole (#1741), or nothing where some of it stays. It says
 * all there is to approve, since nothing is granted and nothing is left.
 */
function takenWholeLine(
  name: ClientFieldName,
  state: AdminClient,
  client: AdminClient
): RenderedField | undefined {
  const value = 'none: every one of them is removed';
  if (name === 'spawnAllowlist' || name === 'eventAudiences') {
    return client[name].length === 0
      ? { label: name, before: `${state[name].length} entries`, value }
      : undefined;
  }
  if (
    name !== 'registeredRights' ||
    Object.keys(client.registeredRights).length > 0
  )
    return undefined;
  const entries = Object.values(state.registeredRights);
  const count = (of: (entry: AgentRights[string]) => unknown) =>
    entries.reduce((sum, entry) => sum + listOf(of(entry)).length, 0);
  return {
    label: name,
    before: `${count((entry) => entry.actions)} actions and ${count((entry) => entry.locations)} locations of ${Object.keys(state.registeredRights).sort().join(', ')}`,
    value,
  };
}

/** A list or key set that is set where it was null, or the reverse. */
function presenceLine(
  name: ClientFieldName,
  before: unknown,
  after: unknown
): RenderedField {
  const state = (value: unknown) =>
    value === null
      ? 'null'
      : `${name === 'jwks' ? keysOf(value).length : listOf(value).length} entries`;
  return { label: name, before: state(before), value: state(after) };
}

/**
 * The lines of a change from `state` to `client`, after `headerLines` lines
 * that name the client: each changed field in the order of the field table;
 * a list as the entries it removes and adds, a key set as its keys, any
 * other field beside the value it replaces. A client that becomes
 * `native_backend` without the DPoP that profile has by default says so, even
 * where the stored value stays `false` (`declinesDpopDefault`), and a list that
 * takes effect again is shown as added (`reviewedState`). An agent type of
 * `spawnAllowlist` is shown with its name, from `names`.
 *
 * Where that is more than an approval shows, a list of an agent type or of a
 * reporting client that is taken away whole is one line (`takenWholeLine`): the
 * longest may not keep a client from losing what it may do.
 */
export function clientChangeLines(
  state: AdminClient,
  client: AdminClient,
  headerLines: number,
  names: AgentTypeNames = {}
): ClientChangeLines {
  const each = changeLines(state, client, headerLines, names, false);
  return each.problems.length === 0
    ? each
    : changeLines(state, client, headerLines, names, true);
}

/** {@link clientChangeLines}, with each list taken away whole on one line where `short`. */
function changeLines(
  state: AdminClient,
  client: AdminClient,
  headerLines: number,
  names: AgentTypeNames,
  short: boolean
): ClientChangeLines {
  const lines = new LineCollector();
  const shownState = reviewedState(state, client);
  for (const name of reviewedClientFields(state, client)) {
    const before = shownState[name];
    const after = client[name];
    const whole = short ? takenWholeLine(name, state, client) : undefined;
    if (whole !== undefined) {
      lines.add(name, whole);
      continue;
    }
    if (
      name === 'dpopBoundAccessTokens' &&
      declinesDpopDefault(state, client)
    ) {
      lines.add(name, {
        label: name,
        before: shownValue(before),
        value: `${shownValue(after)}: off, though a native_backend client has it on by default`,
      });
      continue;
    }
    if (name === 'registeredRights') {
      for (const line of rightsLines(before, after)) lines.add(name, line);
      continue;
    }
    if (LIST_FIELDS.has(name) || name === 'jwks') {
      const entries = name === 'jwks' ? keysOf : listOf;
      const label = name === 'jwks' ? 'jwks key' : name;
      const shown =
        name === 'spawnAllowlist'
          ? (entry: unknown) => spawnEntry(entry, names)
          : shownValue;
      if (before === null || after === null)
        lines.add(name, presenceLine(name, before, after));
      for (const entry of missingFrom(entries(after), entries(before))) {
        lines.add(name, {
          label: `${label} removed`,
          value: shown(entry),
        });
      }
      for (const entry of missingFrom(entries(before), entries(after))) {
        lines.add(name, { label: `${label} added`, value: shown(entry) });
      }
      continue;
    }
    lines.add(name, {
      label: name,
      before: shownValue(before),
      value: shownValue(after),
    });
  }
  return lines.done(headerLines);
}

/**
 * The lines of a registration's settings, after `headerLines` lines: each
 * member the body names, in the order of the field table; a list one entry
 * per line, a key set one key per line.
 */
export function clientCreateLines(
  body: unknown,
  headerLines: number
): ClientChangeLines {
  const named = (
    typeof body === 'object' && body !== null ? body : {}
  ) as Record<string, unknown>;
  const lines = new LineCollector();
  for (const name of Object.keys(CLIENT_FIELDS) as ClientFieldName[]) {
    if (!Object.hasOwn(named, name)) continue;
    const value = named[name];
    if (name === 'registeredRights') {
      // A creation replaces nothing, and its approval is bound to no state: a
      // line with a `before` is one no approval could be filed with (#902).
      for (const { before: _none, ...line } of rightsLines({}, value))
        lines.add(name, line);
      continue;
    }
    if ((LIST_FIELDS.has(name) || name === 'jwks') && value !== null) {
      const entries = name === 'jwks' ? keysOf(value) : listOf(value);
      for (const entry of entries) {
        lines.add(name, {
          label: name === 'jwks' ? 'jwks key' : name,
          value: shownValue(entry),
        });
      }
      continue;
    }
    lines.add(name, { label: name, value: shownValue(value) });
  }
  return lines.done(headerLines);
}

/** The lines that name the client of an update, a deletion or a switch. */
export const CLIENT_HEADER_LINES = 2;

/** The lines a registration starts with: what it does. */
export const CREATE_HEADER_LINES = 1;
