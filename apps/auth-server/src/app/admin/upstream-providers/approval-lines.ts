import type { RenderedField } from '../../helpers/admin-operations';
import type { MapperLineProblem, MapperLines } from '../mappers/approval-lines';
import { fitsLine } from '../resource-servers/approval-lines';
import type { AdminUpstreamMapper } from './representation';

/**
 * THE LINES AN APPROVER IS SHOWN OF AN IDENTITY-PROVIDER MAPPER CHANGE
 * (#713): every value in full, or no approval at all, as for a token mapper
 * (`../mappers/approval-lines.ts`).
 *
 * The provider, the mapper's name, the claim it reads, the attribute it
 * writes and its transform are each a line, and a change with a value longer
 * than one line shows is refused before it is filed: an update in its state
 * check (422), an addition by its body schema (400).
 *
 * Kept apart from `./operations.ts` so the route schemas can use it too; it
 * imports no value from the registry or the approval engine, which import the
 * operations.
 */

/** What a mapper's lines read: its name and its document. */
export interface UpstreamMapperLineInput {
  readonly name?: unknown;
  readonly definition?: unknown;
}

/** One line: its label, its value, and the member of the body it shows. */
interface Line {
  readonly label: string;
  readonly value: string;
  readonly pointer: string;
}

/** A value as a line shows it: a string as it is, anything else as JSON. */
const shown = (value: unknown): string =>
  typeof value === 'string' ? value : (JSON.stringify(value) ?? String(value));

/** The line of the provider a mapper belongs to, which a path names. */
export function upstreamProviderLine(provider: unknown): RenderedField {
  return {
    label: 'provider',
    value: `${shown(provider)}: every sign-in through it`,
  };
}

/** Every line of a mapper: its name, then each member of its document. */
function linesOf(input: UpstreamMapperLineInput): Line[] {
  const lines: Line[] = [];
  if (input.name !== undefined) {
    lines.push({ label: 'name', value: shown(input.name), pointer: '/name' });
  }
  const { definition } = input;
  if (
    typeof definition !== 'object' ||
    definition === null ||
    Array.isArray(definition)
  ) {
    return lines;
  }
  const document = definition as Record<string, unknown>;
  return [
    ...lines,
    {
      label: 'claim',
      value: shown(document['claim']),
      pointer: '/definition/claim',
    },
    {
      label: 'attribute',
      value: shown(document['attribute']),
      pointer: '/definition/attribute',
    },
    {
      label: 'transform',
      value: shown(document['transform'] ?? 'none'),
      pointer: '/definition/transform',
    },
  ];
}

/** The problems of `lines`: each line that would not be shown in full. */
const problemsOf = (lines: readonly Line[]): MapperLineProblem[] =>
  lines
    .filter((line) => !fitsLine(line.value))
    .map(({ pointer }) => ({
      pointer,
      message: `${pointer.slice(1)} holds a value too long to show an approver in full: an approval shows every value whole`,
    }));

/** What an approver is shown of an addition: the mapper as the body names it. */
export function upstreamMapperCreateLines(body: unknown): MapperLines {
  const input = (
    typeof body === 'object' && body !== null ? body : {}
  ) as UpstreamMapperLineInput;
  const lines = linesOf(input);
  return {
    fields: lines.map(({ label, value }) => ({ label, value })),
    problems: problemsOf(lines),
  };
}

/**
 * What an approver is shown of a change: every line of the mapper after the
 * change beside the line it replaces. What the change sets is held to one
 * line each; what it replaces was held to it when it was set.
 */
export function upstreamMapperChangeLines(
  state: AdminUpstreamMapper,
  after: { readonly name: string; readonly definition: unknown }
): MapperLines {
  const old = new Map(linesOf(state).map((line) => [line.label, line.value]));
  const next = linesOf(after);
  return {
    fields: next.map(({ label, value }) => ({
      label,
      value,
      before: old.get(label) ?? 'none',
    })),
    problems: problemsOf(next),
  };
}

/** What an approver is shown of a deletion: the mapper as it stood. */
export function upstreamMapperDeleteLines(
  state: AdminUpstreamMapper
): readonly RenderedField[] {
  return linesOf(state).map(({ label, value }) => ({ label, value }));
}
