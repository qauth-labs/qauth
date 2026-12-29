import { CliError } from '../errors';
import { printable } from '../text';

/**
 * AN ERROR ANSWER OF THE ADMIN API (RFC 9457, ADR-019 Decision 7): the CLI
 * branches on its status and `code`, and shows its `detail` (or `title`),
 * the fields at fault (`errors`) and the `trace_id` an operator finds the
 * request by. Every string is shown {@link printable}.
 */

/** The members of a problem document the CLI reads. */
export interface Problem {
  readonly status: number;
  readonly code?: string;
  readonly title?: string;
  readonly detail?: string;
  readonly traceId?: string;
  readonly errors: readonly {
    readonly pointer: string;
    readonly message: string;
  }[];
}

const text = (value: unknown): string | undefined =>
  typeof value === 'string' && value !== '' ? value : undefined;

/** The problem `body` describes, answered with `status`. */
export function problemOf(status: number, body: string): Problem {
  let parsed: Record<string, unknown> = {};
  try {
    const value: unknown = JSON.parse(body);
    if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
      parsed = value as Record<string, unknown>;
    }
  } catch {
    // Not a problem document, as a proxy in front of the listener may answer.
  }
  const errors = Array.isArray(parsed['errors'])
    ? (parsed['errors'] as unknown[]).flatMap((entry) => {
        if (typeof entry !== 'object' || entry === null) return [];
        const { pointer, message } = entry as Record<string, unknown>;
        return typeof message === 'string'
          ? [{ pointer: typeof pointer === 'string' ? pointer : '', message }]
          : [];
      })
    : [];
  const code = text(parsed['code']);
  const title = text(parsed['title']);
  const detail = text(parsed['detail']);
  const traceId = text(parsed['trace_id']);
  return {
    status,
    errors,
    ...(code === undefined ? {} : { code }),
    ...(title === undefined ? {} : { title }),
    ...(detail === undefined ? {} : { detail }),
    ...(traceId === undefined ? {} : { traceId }),
  };
}

/** A refusal of the admin API, as the CLI reports it. */
export class AdminApiError extends CliError {
  readonly problem: Problem;

  constructor(problem: Problem, what: string) {
    const said = problem.detail ?? problem.title ?? 'the server gave no reason';
    const tags = [
      `HTTP ${problem.status}`,
      ...(problem.code === undefined ? [] : [problem.code]),
      ...(problem.traceId === undefined ? [] : [`trace ${problem.traceId}`]),
    ];
    const lines = [`${what} was refused: ${said} (${tags.join(', ')})`];
    for (const { pointer, message } of problem.errors) {
      lines.push(`  ${pointer === '' ? '(the body)' : pointer}: ${message}`);
    }
    super(lines.map(printable).join('\n'));
    this.problem = problem;
    this.name = 'AdminApiError';
  }
}
