import type { AdminSchemas } from '@qauth-labs/admin';
import { Alert, Button, Input, Label, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { useId, useRef, useState } from 'react';

import type { AgentTypeChoice } from '../server/clients';
import {
  CheckControl,
  ChoicesControl,
  ClientFormFrame,
  type ClientFormProblem,
  ClientSettingRow,
  LinesControl,
  linesIn,
  SelectControl,
  useClientFieldLabel,
  useProblemText,
} from './clients';
import { plainText } from './user-data';

/**
 * THE AGENT TAB OF A CLIENT (#1741, ADR-014 §1, §5 and §11): whether the client
 * is an agent, the most it may do for a person (its mode), the agent types an
 * agent of it may start, and the most it may ever hold of each credential
 * adapter. One form, since the last two are an agent type's alone: a client that
 * stops being one loses them in the same change.
 *
 * The form sends a merge patch of what it changed, adapter by adapter. Every
 * change is a security change, whatever its direction, which the admin API's
 * preview says and the approval shows entry by entry.
 */

type AdminClient = AdminSchemas.AdminClient;
type Rights = AdminClient['registeredRights'];

/** One adapter's rights, as the form edits them. */
export interface AdapterDraft {
  /** Tells the rows apart while their names are edited. */
  readonly key: number;
  readonly adapter: string;
  /** One on each line. */
  readonly actions: string;
  /** Whether the actions hold at the places listed alone; otherwise at every place. */
  readonly bounded: boolean;
  readonly locations: string;
}

/** What the Agent tab edits. */
export interface AgentDraft {
  readonly isAgent: boolean;
  readonly maxAgentMode: string;
  readonly spawnAllowlist: readonly string[];
  readonly rights: readonly AdapterDraft[];
}

export function agentDraftOf(client: AdminClient): AgentDraft {
  return {
    isAgent: client.isAgent,
    maxAgentMode: client.maxAgentMode ?? '',
    spawnAllowlist: [...client.spawnAllowlist],
    rights: Object.entries(client.registeredRights).map(
      ([adapter, { actions, locations }], key) => ({
        key,
        adapter,
        actions: actions.join('\n'),
        bounded: locations !== undefined,
        locations: locations?.join('\n') ?? '',
      })
    ),
  };
}

/** Whether the draft is an agent type: an agent with a mode, which alone may start others and hold rights. */
const isAgentTypeDraft = (
  draft: Pick<AgentDraft, 'isAgent' | 'maxAgentMode'>
): boolean => draft.isAgent && draft.maxAgentMode !== '';

/** The name of a credential adapter, as the admin API takes one (`CREDENTIAL_ADAPTER_NAME_PATTERN`). */
const ADAPTER_NAME = /^[a-z0-9][a-z0-9-]{0,31}$/;

/** Whether two lists hold the same entries, in any order: each is a set. */
const sameEntries = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((entry) => b.includes(entry));

/** Whether two bounds on the places are the same, none of them for every place. */
const sameBound = (
  a: readonly string[] | undefined,
  b: readonly string[] | undefined
): boolean =>
  a === undefined || b === undefined ? a === b : sameEntries(a, b);

/** The rights the draft's rows make, or what is wrong with a row's name. A row left blank is none. */
function rightsIn(
  rows: readonly AdapterDraft[]
): { readonly rights: Rights } | { readonly problem: ClientFormProblem } {
  const rights: Rights = {};
  for (const row of rows) {
    const adapter = row.adapter.trim();
    const actions = linesIn(row.actions);
    const locations = linesIn(row.locations);
    if (adapter === '' && actions.length === 0 && locations.length === 0)
      continue;
    if (!ADAPTER_NAME.test(adapter))
      return { problem: { kind: 'adapter-name' } };
    if (Object.hasOwn(rights, adapter))
      return { problem: { kind: 'adapter-twice', adapter } };
    rights[adapter] = {
      actions,
      ...(row.bounded ? { locations } : {}),
    };
  }
  return { rights };
}

/** The merge patch (RFC 7396) from the rights `held` to those `wanted`: `null` takes one away. */
function rightsPatchOf(held: Rights, wanted: Rights): Record<string, unknown> {
  const patch: Record<string, unknown> = {};
  for (const adapter of Object.keys(held)) {
    if (!Object.hasOwn(wanted, adapter)) patch[adapter] = null;
  }
  for (const [adapter, entry] of Object.entries(wanted)) {
    const was = Object.hasOwn(held, adapter) ? held[adapter] : undefined;
    const actions =
      was === undefined || !sameEntries(was.actions, entry.actions);
    const places =
      was === undefined || !sameBound(was.locations, entry.locations);
    if (!actions && !places) continue;
    patch[adapter] = {
      ...(actions ? { actions: entry.actions } : {}),
      ...(places && (was !== undefined || entry.locations !== undefined)
        ? { locations: entry.locations ?? null }
        : {}),
    };
  }
  return patch;
}

/**
 * The patch the Agent tab's draft makes: only what it changes, or what keeps it
 * from being sent. A draft that is no agent type names neither list: the admin
 * API takes both away with the mode, and the review shows it. Where the client
 * was none before, and holds one all the same, the patch takes it away by name.
 */
export function agentPatchOf(
  client: AdminClient,
  draft: AgentDraft
):
  | { readonly patch: Record<string, unknown> }
  | { readonly problem: ClientFormProblem } {
  const patch: Record<string, unknown> = {};
  if (draft.isAgent !== client.isAgent) patch['isAgent'] = draft.isAgent;
  const mode = draft.maxAgentMode === '' ? null : draft.maxAgentMode;
  if (mode !== client.maxAgentMode) patch['maxAgentMode'] = mode;
  if (!isAgentTypeDraft(draft)) {
    if (Object.keys(patch).length === 0) {
      if (client.spawnAllowlist.length > 0) patch['spawnAllowlist'] = null;
      if (Object.keys(client.registeredRights).length > 0)
        patch['registeredRights'] = null;
    }
    return { patch };
  }
  if (!sameEntries(draft.spawnAllowlist, client.spawnAllowlist))
    patch['spawnAllowlist'] = [...draft.spawnAllowlist];
  const wanted = rightsIn(draft.rights);
  if ('problem' in wanted) return wanted;
  const rights = rightsPatchOf(client.registeredRights, wanted.rights);
  if (Object.keys(rights).length > 0) patch['registeredRights'] = rights;
  return { patch };
}

/**
 * The agent types the client's own list may hold: the realm's, and the client
 * itself, which is one as soon as a save makes it one. `null` when the realm's
 * could not be read.
 */
export function agentTypesFor(
  client: Pick<AdminClient, 'client_id' | 'name'>,
  agentTypes: readonly AgentTypeChoice[] | null
): readonly AgentTypeChoice[] | null {
  if (agentTypes === null) return null;
  const { client_id, name } = client;
  return agentTypes.some((type) => type.client_id === client_id)
    ? agentTypes
    : [...agentTypes, { client_id, name }];
}

/**
 * An agent type as the tab and the review name it: its name, and the client_id
 * the list holds. The review shows one on each line, so a line break in a name,
 * which the owner of a client may choose, is written out: it starts no line.
 */
function useAgentTypeName(
  types: readonly AgentTypeChoice[] | null
): (clientId: string) => string {
  const { t } = useTranslator();
  return (clientId) => {
    const type = types?.find((entry) => entry.client_id === clientId);
    if (type !== undefined)
      return t('admin.clients.spawn.type', {
        name: plainText(type.name),
        clientId,
      });
    return types === null
      ? clientId
      : t('admin.clients.spawn.gone', { clientId });
  };
}

/**
 * A changed agent field as the review shows it: an empty mode in the form's own
 * words, each agent type by its name and client_id, and each right on a line
 * under its adapter. `types` is `null` where the page did not read them.
 */
export function useAgentFieldText(
  types: readonly AgentTypeChoice[] | null
): (path: string, value: unknown) => unknown {
  const { t } = useTranslator();
  const typeName = useAgentTypeName(types);
  const lines = (entries: readonly string[]) =>
    entries.length === 0 ? null : entries.join('\n');
  return (path, value) => {
    switch (path) {
      case 'maxAgentMode':
        return value ?? t('admin.clients.agent-mode.none');
      case 'spawnAllowlist':
        return lines((value as readonly string[]).map(typeName));
      case 'registeredRights':
        return lines(
          Object.entries(value as Rights).flatMap(
            ([adapter, { actions, locations }]) => [
              ...actions.map((action) =>
                t('admin.clients.rights.line.action', { adapter, action })
              ),
              ...(locations === undefined
                ? [t('admin.clients.rights.line.everywhere', { adapter })]
                : locations.length === 0
                  ? [t('admin.clients.rights.line.nowhere', { adapter })]
                  : locations.map((location) =>
                      t('admin.clients.rights.line.location', {
                        adapter,
                        location,
                      })
                    )),
            ]
          )
        );
      default:
        return value;
    }
  };
}

/** One adapter's rights: its name, its actions, and the places they hold at. */
function AdapterFields({
  row,
  disabled,
  focused,
  onChange,
  onRemove,
}: {
  readonly row: AdapterDraft;
  readonly disabled: boolean;
  /** Called with the name's field as the row is drawn. */
  readonly focused: (field: HTMLInputElement | null) => void;
  readonly onChange: (row: AdapterDraft) => void;
  readonly onRemove: () => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const name = row.adapter.trim();
  return (
    <fieldset
      data-adapter={name}
      className="rounded-control border-border m-0 flex min-w-0 flex-col gap-3 border p-3"
    >
      <legend className="text-foreground px-1 text-sm font-medium">
        {name === ''
          ? t('admin.clients.rights.new')
          : t('admin.clients.rights.of', { adapter: name })}
      </legend>
      <div className="flex flex-col gap-1">
        <Label htmlFor={`${id}-name`}>{t('admin.clients.rights.name')}</Label>
        <Input
          ref={focused}
          id={`${id}-name`}
          value={row.adapter}
          disabled={disabled}
          spellCheck={false}
          autoCapitalize="none"
          onChange={(event) =>
            onChange({ ...row, adapter: event.target.value })
          }
          className="font-mono sm:max-w-96"
        />
      </div>
      <div className="flex flex-col gap-1">
        <Label htmlFor={`${id}-actions`}>
          {t('admin.clients.rights.actions')}
        </Label>
        <LinesControl
          field={{
            id: `${id}-actions`,
            'aria-describedby': `${id}-bound-help`,
          }}
          value={row.actions}
          onChange={(actions) => onChange({ ...row, actions })}
          disabled={disabled}
        />
      </div>
      <CheckControl
        field={{ id: `${id}-bound`, 'aria-describedby': `${id}-bound-help` }}
        checked={row.bounded}
        onChange={(bounded) => onChange({ ...row, bounded })}
        disabled={disabled}
      >
        {t('admin.clients.rights.bounded')}
      </CheckControl>
      <Text id={`${id}-bound-help`} className="text-muted-foreground text-sm">
        {row.bounded
          ? t('admin.clients.rights.bounded-help')
          : t('admin.clients.rights.unbounded-help')}
      </Text>
      {row.bounded ? (
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-locations`}>
            {t('admin.clients.rights.locations')}
          </Label>
          <LinesControl
            field={{
              id: `${id}-locations`,
              'aria-describedby': `${id}-bound-help`,
            }}
            value={row.locations}
            onChange={(locations) => onChange({ ...row, locations })}
            disabled={disabled}
          />
        </div>
      ) : null}
      <div>
        <Button
          type="button"
          variant="outline"
          disabled={disabled}
          onClick={onRemove}
        >
          {name === ''
            ? t('admin.clients.rights.remove-new')
            : t('admin.clients.rights.remove', { adapter: name })}
        </Button>
      </div>
    </fieldset>
  );
}

/**
 * The Agent tab's form: whether the client is an agent and its mode; then, for an
 * agent type, the realm's agent types to choose from and a group of fields for
 * each credential adapter; and what is stored now, as JSON.
 */
export function ClientAgentForm({
  client,
  agentTypes,
  locked,
  onReview,
}: {
  readonly client: AdminClient;
  /** The realm's agent types, or `null` when they could not be read. */
  readonly agentTypes: readonly AgentTypeChoice[] | null;
  readonly locked: boolean;
  /** Review the patch: `false` when it changes nothing. */
  readonly onReview: (patch: Record<string, unknown>) => boolean;
}) {
  const { t } = useTranslator();
  const label = useClientFieldLabel();
  const problemText = useProblemText();
  const [draft, setDraft] = useState<AgentDraft>(() => agentDraftOf(client));
  const [problem, setProblem] = useState<ClientFormProblem | null>(null);
  const [unchanged, setUnchanged] = useState(false);
  const nextKey = useRef(draft.rights.length);
  /** The row whose name takes the focus as it is drawn: the one just added. */
  const added = useRef<number | null>(null);
  const addButton = useRef<HTMLButtonElement>(null);
  const set = <K extends keyof AgentDraft>(key: K, value: AgentDraft[K]) =>
    setDraft((current) => ({ ...current, [key]: value }));

  const types = agentTypesFor(client, agentTypes);
  const typeName = useAgentTypeName(types);
  const known = new Set((types ?? [client]).map((type) => type.client_id));
  const choices = [
    // What is listed and is no agent type any more stays a choice, so it can be taken off.
    ...client.spawnAllowlist.filter((clientId) => !known.has(clientId)),
    ...known,
  ];

  return (
    <ClientFormFrame
      heading={t('admin.clients.agent.heading')}
      body={t('admin.clients.agent.body')}
      locked={locked}
      onSubmit={() => {
        setUnchanged(false);
        const result = agentPatchOf(client, draft);
        if ('problem' in result) {
          setProblem(result.problem);
          return;
        }
        setProblem(null);
        if (!onReview(result.patch)) setUnchanged(true);
      }}
    >
      {problem === null ? null : (
        <Alert variant="error">{t('admin.clients.problem.summary')}</Alert>
      )}
      {unchanged ? (
        <Alert variant="info">{t('admin.clients.unchanged')}</Alert>
      ) : null}
      <ClientSettingRow
        field="isAgent"
        value={client.isAgent}
        control={(field) => (
          <CheckControl
            field={field}
            checked={draft.isAgent}
            onChange={(value) => set('isAgent', value)}
            disabled={locked}
          >
            {t('admin.clients.agent.check')}
          </CheckControl>
        )}
      />
      {draft.isAgent ? (
        <ClientSettingRow
          field="maxAgentMode"
          value={client.maxAgentMode}
          control={(field) => (
            <SelectControl
              field={field}
              value={draft.maxAgentMode}
              onChange={(value) => set('maxAgentMode', value)}
              disabled={locked}
              options={[
                { value: '', label: t('admin.clients.agent-mode.none') },
                {
                  value: 'readonly',
                  label: t('admin.clients.agent-mode.readonly'),
                },
                { value: 'admin', label: t('admin.clients.agent-mode.admin') },
                { value: 'exec', label: t('admin.clients.agent-mode.exec') },
              ]}
            />
          )}
        />
      ) : null}
      {isAgentTypeDraft(draft) ? (
        <>
          <ClientSettingRow
            field="spawnAllowlist"
            value={client.spawnAllowlist}
            control={(field) => (
              <div className="flex flex-col gap-2">
                <ChoicesControl
                  field={field}
                  legend={label('spawnAllowlist') ?? 'spawnAllowlist'}
                  chosen={draft.spawnAllowlist}
                  onChange={(value) => set('spawnAllowlist', value)}
                  disabled={locked}
                  options={choices.map((clientId) => ({
                    value: clientId,
                    label: typeName(clientId),
                  }))}
                />
                {agentTypes === null ? (
                  <Text className="text-muted-foreground text-sm">
                    {t('admin.clients.spawn.unread')}
                  </Text>
                ) : null}
              </div>
            )}
          />
          <ClientSettingRow
            field="registeredRights"
            value={client.registeredRights}
            {...(problem === null ? {} : { error: problemText(problem) })}
            control={(field) => (
              <div
                id={field.id}
                role="group"
                aria-label={label('registeredRights')}
                aria-describedby={field['aria-describedby']}
                className="flex flex-col gap-3"
              >
                {draft.rights.map((row) => (
                  <AdapterFields
                    key={row.key}
                    row={row}
                    disabled={locked}
                    focused={(input) => {
                      if (input === null || added.current !== row.key) return;
                      added.current = null;
                      input.focus();
                    }}
                    onChange={(changed) =>
                      set(
                        'rights',
                        draft.rights.map((entry) =>
                          entry.key === row.key ? changed : entry
                        )
                      )
                    }
                    onRemove={() => {
                      set(
                        'rights',
                        draft.rights.filter((entry) => entry.key !== row.key)
                      );
                      addButton.current?.focus();
                    }}
                  />
                ))}
                <div>
                  <Button
                    ref={addButton}
                    type="button"
                    variant="outline"
                    disabled={locked}
                    onClick={() => {
                      const key = nextKey.current;
                      nextKey.current += 1;
                      added.current = key;
                      set('rights', [
                        ...draft.rights,
                        {
                          key,
                          adapter: '',
                          actions: '',
                          // The narrower of the two: every place is for the admin to say.
                          bounded: true,
                          locations: '',
                        },
                      ]);
                    }}
                  >
                    {t('admin.clients.rights.add')}
                  </Button>
                </div>
              </div>
            )}
          />
        </>
      ) : (
        <Text>{t('admin.clients.agent.no-type')}</Text>
      )}
      <StoredAgentJson client={client} />
    </ClientFormFrame>
  );
}

/** The advanced view: the agent members as the admin API answers them, before any edit. */
function StoredAgentJson({ client }: { readonly client: AdminClient }) {
  const { t } = useTranslator();
  const { isAgent, maxAgentMode, spawnAllowlist, registeredRights } = client;
  return (
    <details
      data-stored-json
      className="rounded-surface border-border border p-3"
    >
      <summary className="text-foreground cursor-pointer font-medium">
        {t('admin.clients.agent.stored')}
      </summary>
      <pre className="mt-3 font-mono text-xs wrap-anywhere whitespace-pre-wrap">
        {JSON.stringify(
          { isAgent, maxAgentMode, spawnAllowlist, registeredRights },
          null,
          2
        )}
      </pre>
    </details>
  );
}
