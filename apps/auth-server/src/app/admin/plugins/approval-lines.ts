import { isDeepStrictEqual } from 'node:util';

import type { DescribedAuthMethodPlugin } from '@qauth-labs/fastify-plugin-federation';
import { withoutConfigMembers } from '@qauth-labs/fastify-plugin-federation';

import type { RenderedField } from '../../helpers/admin-operations';
import type { UnprocessableField } from '../../helpers/api-request-errors';
import { fitsLine, lineParts, LINES_MAX } from '../clients/approval-lines';
import { stateOf } from './state';

/**
 * THE LINES AN APPROVER IS SHOWN OF A PLUGIN CHANGE (#600): every member of
 * the config a request sets, changes, removes or turns on, whole, with the
 * value it replaces; or no approval at all.
 *
 * An approver sees only the display the approval stored, which cuts a longer
 * value and holds a bounded number of lines (`admin/approvals/display.ts`). So
 * a value longer than a line is shown over several, and a request that needs
 * more lines than the display holds is refused before it is filed (422), as a
 * client's is (`admin/clients/approval-lines.ts`). A secret member is named,
 * and whether the realm holds a value of it; its value is never shown.
 */

/** The most characters of a label an approval shows (`DISPLAY_LIMITS.label`). */
const LABEL_MAX = 100;

/** The realm's state of a plugin, as an approval of a change of it is bound to and shows it. */
export interface PluginApprovalState {
  readonly plugin: string;
  readonly package: string;
  readonly type: string;
  readonly enabled: boolean;
  /** The plain members, without one the plugin now marks secret. */
  readonly config: Readonly<Record<string, unknown>>;
  /** The secret members that hold a value, by path. */
  readonly secretsSet: readonly string[];
  /** Why the state is not this plugin's (#949), or `null`. */
  readonly mismatch: string | null;
  readonly version: number;
}

/** The state of `plugin` in a realm whose row is `row`, for an approval. */
export function pluginApprovalState(
  plugin: DescribedAuthMethodPlugin,
  row: Parameters<typeof stateOf>[1]
): PluginApprovalState {
  const state = stateOf(plugin, row);
  return {
    plugin: plugin.id,
    package: plugin.package,
    type: plugin.type,
    enabled: state.enabled,
    config: withoutConfigMembers(state.config, plugin.secretPaths),
    secretsSet: plugin.secretPaths.filter((path) =>
      Object.hasOwn(state.secrets, path)
    ),
    mismatch: state.mismatch,
    version: state.version,
  };
}

/** The lines of a change, and what keeps them from being shown in full. */
export interface PluginChangeLines {
  readonly fields: readonly RenderedField[];
  readonly problems: readonly UnprocessableField[];
}

const recordOf = (value: unknown): Readonly<Record<string, unknown>> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};

/** A config value as an approver reads it: JSON. */
const json = (value: unknown): string => JSON.stringify(value) ?? 'null';

/** `text` under `label`, over as many lines as show it whole. */
function wholeLines(label: string, text: string): RenderedField[] {
  const parts = lineParts(text);
  return parts.map((value, index) => ({
    label:
      parts.length === 1 ? label : `${label} (${index + 1}/${parts.length})`,
    value,
  }));
}

/** `fields`, with a problem when a label is cut or there are more than an approval shows. */
function checked(fields: readonly RenderedField[]): PluginChangeLines {
  const problems: UnprocessableField[] = [];
  if (fields.some(({ label }) => !fitsLine(label, LABEL_MAX))) {
    problems.push({
      pointer: '',
      message: 'a member has a name too long to show an approver in full',
    });
  }
  if (fields.length > LINES_MAX) {
    problems.push({
      pointer: '',
      message: `the plugin's configuration needs ${fields.length} lines to show an approver, more than ${LINES_MAX}: an approval shows every value whole`,
    });
  }
  return { fields, problems };
}

/** The lines of the plain members a configure adds, changes and removes, then the names of the rest. */
function configLines(
  before: Readonly<Record<string, unknown>>,
  after: Readonly<Record<string, unknown>>
): RenderedField[] {
  const fields: RenderedField[] = [];
  const kept: string[] = [];
  for (const member of [
    ...new Set([...Object.keys(before), ...Object.keys(after)]),
  ].sort()) {
    const label = `config.${member}`;
    if (!Object.hasOwn(after, member)) {
      fields.push(...wholeLines(`${label} removed`, json(before[member])));
    } else if (!Object.hasOwn(before, member)) {
      fields.push(...wholeLines(`${label} added`, json(after[member])));
    } else if (isDeepStrictEqual(before[member], after[member])) {
      kept.push(member);
    } else {
      const was = json(before[member]);
      const now = json(after[member]);
      if (fitsLine(was) && fitsLine(now))
        fields.push({ label, before: was, value: now });
      else {
        fields.push(
          ...wholeLines(`${label} before`, was),
          ...wholeLines(`${label} after`, now)
        );
      }
    }
  }
  if (kept.length > 0) {
    fields.push(
      ...wholeLines('config members kept as they are', kept.join(', '))
    );
  }
  return fields;
}

/** The lines of a configure (`plugins.update`) of `body` over `state`. */
export function pluginUpdateLines(
  state: PluginApprovalState,
  body: unknown
): PluginChangeLines {
  const { version, config, secrets } = recordOf(body);
  const changes = recordOf(secrets);
  const isSet = (path: string) => state.secretsSet.includes(path);
  const fields: RenderedField[] = [
    { label: 'replaces the state of version', value: json(version) },
  ];
  if (state.mismatch !== null) {
    fields.push({
      label: 'state held now',
      value: `not written for the installed plugin (${state.mismatch}): its secrets and its claim mappers are removed, and the plugin stays off`,
    });
  }
  fields.push(...configLines(state.config, recordOf(config)));
  for (const [path, value] of Object.entries(changes)) {
    fields.push({
      label: `secret ${path}`,
      value:
        value === null ? 'cleared' : 'set to a new sealed value (not shown)',
      before: isSet(path) ? 'set (not shown)' : 'not set',
    });
  }
  const kept = state.secretsSet.filter((path) => !Object.hasOwn(changes, path));
  if (kept.length > 0)
    fields.push(...wholeLines('secrets kept', kept.join(', ')));
  return checked(fields);
}

/** The lines of an enable (`plugins.enable`): all it turns on. */
export function pluginEnableLines(
  state: PluginApprovalState,
  body: unknown
): PluginChangeLines {
  return checked([
    {
      label: 'acts on the state of version',
      value: json(recordOf(body)['version']),
    },
    ...wholeLines('package', state.package),
    ...wholeLines('type', state.type),
    ...Object.keys(state.config)
      .sort()
      .flatMap((member) =>
        wholeLines(`config.${member}`, json(state.config[member]))
      ),
    ...wholeLines('secrets set', state.secretsSet.join(', ') || 'none'),
  ]);
}
