import { ANY_CLIENT } from '@qauth-labs/shared-validation';

import type { RenderedField } from '../../helpers/admin-operations';
import { ANY_CLIENT_LINE, fitsLine } from '../resource-servers/approval-lines';
import type { AdminScope } from './representation';

/**
 * THE LINES AN APPROVER IS SHOWN OF A SCOPE CATALOG CHANGE (#702): every
 * change in full, or no approval at all, as for a resource server
 * (`../resource-servers/approval-lines.ts`).
 *
 * An approver sees only the display the approval stored (#901), and the
 * display cuts a longer value to `…`. A cut value could hide what the change
 * grants: a client behind another, a consent text that says something else.
 * So the scope is a line, with whether it is sensitive in its label, each of
 * its consent texts a line, naming the scope and the locale, and each listed
 * client a line. A change that needs more lines than the display holds, or a
 * value longer than one line shows, is refused before it is filed: an update
 * or its preview in its state check (422), an addition by its body schema
 * (400). The renderers draw the same lines.
 *
 * Kept apart from `./operations.ts` so the route schemas can use it too; it
 * imports no value from the registry or the approval engine, which import
 * the operations.
 */

/** The display's cap on the lines of one approval (`DISPLAY_LIMITS.fields`). */
const LINES_MAX = 50;

/** One refused member: a JSON Pointer into the body, and why. */
export interface ScopeLineProblem {
  readonly pointer: string;
  readonly message: string;
}

/** The lines of a change, and what keeps them from being shown in full. */
export interface ScopeLines {
  readonly fields: readonly RenderedField[];
  readonly problems: readonly ScopeLineProblem[];
}

/** What a scope's write sets, as the lines read it. */
export interface ScopeLineSettings {
  readonly text: Readonly<Record<string, string>>;
  readonly sensitive?: boolean;
  readonly clients: AdminScope['clients'];
}

/** Collect `fields`, refusing each value that would not be shown in full. */
class LineCollector {
  readonly fields: RenderedField[] = [];
  readonly problems: ScopeLineProblem[] = [];

  add(pointer: string, field: RenderedField): void {
    const cut = [field.value, field.before].some(
      (text) => text !== undefined && !fitsLine(text)
    );
    if (cut) {
      this.problems.push({
        pointer,
        message: `${pointer.slice(1) || 'the change'} holds a value too long to show an approver in full: an approval shows every value whole`,
      });
    }
    this.fields.push(field);
  }

  /** The lines, refused as a whole when there are more than the display holds. */
  done(headerLines: number): ScopeLines {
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

/** A consent text as a line shows it: the scope it is for, then the text. */
const textLine = (scope: string, text: string): string => `${scope} — ${text}`;

/** Each listed client, a line for each, or the line for every client. */
function addClients(
  lines: LineCollector,
  clients: AdminScope['clients'],
  label: string
): void {
  if (clients === ANY_CLIENT) {
    lines.add('/clients', { label: 'open to', value: ANY_CLIENT_LINE });
    return;
  }
  clients.forEach((clientId, index) =>
    lines.add(`/clients/${index}`, { label, value: clientId })
  );
}

/**
 * The lines of an addition, after `headerLines` lines: the scope, each of its
 * consent texts, and the clients it is open to, each whole.
 */
export function scopeCreateLines(
  body: unknown,
  headerLines: number
): ScopeLines {
  const named = (typeof body === 'object' && body !== null ? body : {}) as {
    scope?: unknown;
    text?: unknown;
    sensitive?: unknown;
    clients?: unknown;
  };
  const lines = new LineCollector();
  const scope = typeof named.scope === 'string' ? named.scope : '';
  lines.add('/scope', {
    label: named.sensitive === true ? 'scope, sensitive' : 'scope',
    value: scope,
  });
  if (typeof named.text === 'object' && named.text !== null) {
    for (const [locale, text] of Object.entries(
      named.text as Record<string, unknown>
    )) {
      if (typeof text !== 'string') continue;
      lines.add('/text', {
        label: `consent text (${locale})`,
        value: textLine(scope, text),
      });
    }
  }
  if (named.clients === ANY_CLIENT || Array.isArray(named.clients)) {
    addClients(lines, named.clients as AdminScope['clients'], 'open to client');
  }
  return lines.done(headerLines);
}

/**
 * The lines of a change from `state` to `next`, after `headerLines` lines:
 * the scope it acts on; its sensitive flag and each consent text it changes,
 * beside the value it replaces; and the clients it is open to, each client
 * removed and added.
 */
export function scopeChangeLines(
  state: AdminScope,
  next: ScopeLineSettings,
  headerLines: number
): ScopeLines {
  const lines = new LineCollector();
  const scope = state.scope;
  lines.add('/scope', {
    label: state.system ? 'system scope' : 'scope',
    value: scope,
  });

  const sensitive = next.sensitive === true;
  if (state.sensitive !== sensitive) {
    lines.add('/sensitive', {
      label: 'sensitive',
      before: state.sensitive ? 'yes' : 'no',
      value: sensitive ? 'yes' : 'no',
    });
  }
  for (const [locale, text] of Object.entries(state.text)) {
    if (!Object.hasOwn(next.text, locale)) {
      lines.add('/text', {
        label: `consent text removed (${locale})`,
        value: textLine(scope, text),
      });
    }
  }
  for (const [locale, text] of Object.entries(next.text)) {
    const before = Object.hasOwn(state.text, locale)
      ? state.text[locale]
      : undefined;
    if (before === undefined) {
      lines.add('/text', {
        label: `consent text added (${locale})`,
        value: textLine(scope, text),
      });
    } else if (before !== text) {
      lines.add('/text', {
        label: `consent text (${locale})`,
        before: textLine(scope, before),
        value: textLine(scope, text),
      });
    }
  }

  const from = state.clients;
  const to = next.clients;
  if (from === ANY_CLIENT && to !== ANY_CLIENT) {
    lines.add('/clients', {
      label: 'open to',
      before: ANY_CLIENT_LINE,
      value: 'only the clients listed below',
    });
    addClients(lines, to, 'open to client');
  } else if (from !== ANY_CLIENT && to === ANY_CLIENT) {
    lines.add('/clients', {
      label: 'open to',
      before: 'only the clients listed',
      value: ANY_CLIENT_LINE,
    });
  } else if (from !== ANY_CLIENT && to !== ANY_CLIENT) {
    for (const clientId of from) {
      if (!to.includes(clientId))
        lines.add('/clients', { label: 'client removed', value: clientId });
    }
    to.forEach((clientId, index) => {
      if (!from.includes(clientId)) {
        lines.add(`/clients/${index}`, {
          label: 'client added',
          value: clientId,
        });
      }
    });
  }
  return lines.done(headerLines);
}

/** A list, whole when it fits a line, or how many entries it holds. */
function listLine(
  label: string,
  values: readonly string[],
  noun: string
): RenderedField {
  const whole = values.join(' ');
  return { label, value: fitsLine(whole) ? whole : `${values.length} ${noun}` };
}

/**
 * The lines of a deletion: the scope, and the clients it was open to, the
 * list whole when it fits a line and counted otherwise. A deletion grants
 * nothing, so nothing it removes keeps it from being filed.
 */
export function scopeDeleteLines(state: AdminScope): readonly RenderedField[] {
  return [
    {
      label: state.sensitive ? 'scope, sensitive' : 'scope',
      value: state.scope,
    },
    state.clients === ANY_CLIENT
      ? { label: 'open to', value: ANY_CLIENT_LINE }
      : listLine('open to', state.clients, 'clients'),
  ];
}

/** The lines an addition starts with: what it does. */
export const CREATE_HEADER_LINES = 1;

/** The lines an update starts with beside the scope: none. */
export const UPDATE_HEADER_LINES = 0;
