import type { RenderedField } from '../../helpers/admin-operations';
import { fitsLine } from '../resource-servers/approval-lines';
import type { AdminTokenMapper } from './representation';

/**
 * THE LINES AN APPROVER IS SHOWN OF A TOKEN MAPPER CHANGE (#704): every value
 * in full, or no approval at all, as for a scope of the catalog
 * (`../scopes/approval-lines.ts`).
 *
 * An approver sees only the display the approval stored (#901), and the
 * display cuts a longer value to `…`. A cut value could hide what a mapper
 * writes: a claim behind a padded path, a constant behind another. So what
 * the mapper is attached to, its name, its type and each member of its
 * document is a line, and a change with a value longer than one line shows is
 * refused before it is filed: an update in its state check (422), an
 * addition by its body schema (400). The renderers draw the same lines.
 *
 * Kept apart from `./operations.ts` so the route schemas can use it too; it
 * imports no value from the registry or the approval engine, which import the
 * operations.
 */

/** One refused member: a JSON Pointer into the body, and why. */
export interface MapperLineProblem {
  readonly pointer: string;
  readonly message: string;
}

/** The lines of a change, and what keeps them from being shown in full. */
export interface MapperLines {
  readonly fields: readonly RenderedField[];
  readonly problems: readonly MapperLineProblem[];
}

/** What a mapper's lines read: its attachment, its name and its document. */
export interface MapperLineInput {
  readonly client_id?: unknown;
  readonly scope?: unknown;
  readonly name?: unknown;
  readonly definition?: unknown;
}

/** One line: its label, its value, and the member of the body it shows. */
interface Line {
  readonly label: string;
  readonly value: string;
  readonly pointer: string;
}

/** The label of the line that shows what a mapper is attached to. */
export const ATTACHED_TO_LABEL = 'attached to';

/** A value as a line shows it: a string as it is, anything else as JSON. */
const shown = (value: unknown): string =>
  typeof value === 'string' ? value : (JSON.stringify(value) ?? String(value));

/** What a mapper is attached to, in words. */
function attachmentLine(input: MapperLineInput): string | undefined {
  if (typeof input.client_id === 'string') {
    return `the client ${input.client_id}: every token of the client that names an account`;
  }
  if (typeof input.scope === 'string') {
    return `the scope ${input.scope}: every token the scope is granted to, of any client`;
  }
  return undefined;
}

/** The lines of a mapper's document, each member a line, in a fixed order. */
function definitionLines(definition: unknown): Line[] {
  if (
    typeof definition !== 'object' ||
    definition === null ||
    Array.isArray(definition)
  ) {
    return [];
  }
  const document = definition as Record<string, unknown>;
  const lines: Line[] = [];
  const add = (label: string, member: string, value: unknown) =>
    lines.push({
      label,
      value: shown(value),
      pointer: `/definition/${member}`,
    });
  add('type', 'type', document['type']);
  if (document['claim'] !== undefined) add('claim', 'claim', document['claim']);
  if (Array.isArray(document['tokens'])) {
    add(
      'written to',
      'tokens',
      (document['tokens'] as unknown[]).map(shown).join(', ')
    );
  }
  switch (document['type']) {
    case 'attribute':
      add('attribute', 'attribute', document['attribute']);
      add('transform', 'transform', document['transform'] ?? 'none');
      break;
    case 'role':
      add(
        'roles of',
        'client',
        typeof document['client'] === 'string'
          ? `the client ${document['client']}`
          : 'the realm (realm roles)'
      );
      break;
    case 'constant':
      add('value', 'value', JSON.stringify(document['value']) ?? 'none');
      break;
    case 'audience':
      add('resource', 'resource', document['resource']);
      break;
  }
  return lines;
}

/** Every line of a mapper: what it is attached to, its name, then its document. */
function mapperLinesOf(input: MapperLineInput): Line[] {
  const lines: Line[] = [];
  const attachment = attachmentLine(input);
  if (attachment !== undefined) {
    lines.push({
      label: ATTACHED_TO_LABEL,
      value: attachment,
      pointer: typeof input.client_id === 'string' ? '/client_id' : '/scope',
    });
  }
  if (input.name !== undefined)
    lines.push({ label: 'name', value: shown(input.name), pointer: '/name' });
  return [...lines, ...definitionLines(input.definition)];
}

/** The problem of a value that does not fit one line. */
const tooLong = (pointer: string): MapperLineProblem => ({
  pointer,
  message: `${pointer.slice(1) || 'the change'} holds a value too long to show an approver in full: an approval shows every value whole`,
});

/** The problems of `lines`: each line that would not be shown in full. */
function collected(lines: readonly Line[]): MapperLineProblem[] {
  const problems: MapperLineProblem[] = [];
  for (const line of lines) {
    if (!fitsLine(line.value)) problems.push(tooLong(line.pointer));
  }
  return problems;
}

/** What an approver is shown of an addition: the mapper as the body names it. */
export function mapperCreateLines(body: unknown): MapperLines {
  const input = (
    typeof body === 'object' && body !== null ? body : {}
  ) as MapperLineInput;
  const lines = mapperLinesOf(input);
  const fields = lines.map(({ label, value }) => ({ label, value }));
  return { fields, problems: collected(lines) };
}

/**
 * What an approver is shown of a change: every line of the mapper as it
 * stood (`before`) beside the mapper after the change, its attachment kept.
 * A member one of them has and the other not reads `none`. What the change
 * sets is held to one line each; what it replaces was held to it when it was
 * set, and is shown as the display shows any value.
 */
export function mapperChangeLines(
  state: AdminTokenMapper,
  after: { readonly name: string; readonly definition: unknown }
): MapperLines {
  const old = mapperLinesOf(state);
  const next = mapperLinesOf({
    client_id: state.client_id,
    scope: state.scope,
    name: after.name,
    definition: after.definition,
  });
  const labels = [
    ...new Set([
      ...old.map((line) => line.label),
      ...next.map((line) => line.label),
    ]),
  ];
  const fields: RenderedField[] = [];
  const lines: Line[] = [];
  for (const label of labels) {
    const was = old.find((line) => line.label === label);
    const now = next.find((line) => line.label === label);
    const value = now?.value ?? 'none';
    const before = was?.value ?? 'none';
    fields.push({ label, value, before });
    if (now !== undefined) lines.push(now);
  }
  return { fields, problems: collected(lines) };
}

/** What an approver is shown of a deletion: the mapper as it stood. */
export function mapperDeleteLines(
  state: AdminTokenMapper
): readonly RenderedField[] {
  return mapperLinesOf(state).map(({ label, value }) => ({ label, value }));
}
