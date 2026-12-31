import type { AdminSchemas } from '@qauth-labs/admin';
import {
  checkTokenMapper,
  CLAIM_TRANSFORMS,
  type ClaimTransform,
  foldClaimName,
  formatClaimPath,
  isReservedClaim,
  MAX_CLAIM_NAME_LENGTH,
  MAX_CLAIM_PATH_DEPTH,
  MAX_CONSTANT_VALUE_LENGTH,
  MAX_TOKEN_MAPPERS_PER_ATTACHMENT,
  RESERVED_CLAIM_PREFIXES,
  RESERVED_CLAIMS,
  TOKEN_MAPPER_TYPES,
  TOKEN_TARGETS,
  type TokenMapperProblem,
  type TokenMapperType,
  type TokenTarget,
} from '@qauth-labs/shared-claim-mappers';
import {
  Alert,
  Button,
  Heading,
  Input,
  KeyValueList,
  Label,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { ConfirmDialog } from '@qauth-labs/ui/interactive';
import { type FormEvent, useEffect, useId, useRef, useState } from 'react';

import type { ConsoleView } from '../server/console-data';
import { MAPPER_PREVIEW_ACTION_PATH } from '../server/mapper-preview-path';
import type {
  MapperAttachment,
  MapperPreviewAnswer,
  MappersDone,
  MappersPanel,
  PreviewAccount,
} from '../server/mappers';
import {
  ChangeOutcome,
  describedChange,
  type DescribedField,
  ListFailureNotice,
  NativeCheckbox,
  type NativeOption,
  NativeSelect,
  OutOfDateNotice,
  type RefusedResult,
} from './administration';
import { type AskedReview, useAskedReview } from './client-review';
import { postAction } from './console-search';
import { Choice, TextField } from './scopes';

/**
 * THE TOKEN MAPPER SCREENS (#704, ADR-020 §2 E, ADR-019 Decision 7): the
 * Mappers tab of a client's page and of a scope's page. A mapper adds a claim,
 * or an audience, to the tokens of its client, or to every token its scope is
 * granted to (#703).
 *
 * - The list shows the mappers in the order the claim step applies them, each
 *   with what it writes, where, and from what.
 * - The editor takes a mapper's name, its type and its source, the claim path
 *   it writes and the tokens it writes to. It checks the document with the
 *   mapper language itself (`@qauth-labs/shared-claim-mappers`), as the admin
 *   API does, before anything is sent: a claim the server sets itself is
 *   refused here, compared as the server compares it (`isReservedClaim`, no
 *   case, `_` or `-`), with the list of those claims shown.
 * - Adding, changing and removing one are security operations: each shows its
 *   diff, then the step-up and its passkey approval. A change and a removal
 *   name the version the page read (`If-Match`), so one made since is
 *   refused, and the tab says the mapper changed.
 * - The preview runs a mapper, the one in the editor or a saved one, for an
 *   account of the realm (`mappers.dryRun`, through
 *   `POST /actions/mapper-preview`): the claims it would add to the access
 *   token, the ID token and userinfo, and the audience it would add. Claims
 *   only, never a token.
 */

/** A mapper's document, as the editor builds it and the admin API stores it. */
type Definition = Readonly<Record<string, unknown>>;

/** What a line of a mapper shows, in the order an approver reads them. */
type LinePath =
  | 'attached'
  | 'name'
  | 'type'
  | 'claim'
  | 'tokens'
  | 'attribute'
  | 'transform'
  | 'roles'
  | 'value'
  | 'resource';

interface MapperLine {
  readonly path: LinePath;
  readonly value: string;
}

/** The longest name of a mapper. */
const NAME_MAX_LENGTH = 100;
/** The longest client_id a role mapper names, as the editor takes it. */
const CLIENT_MAX_LENGTH = 255;
/** The longest resource indicator the editor takes. */
const RESOURCE_MAX_LENGTH = 2048;
/** A character no one-line value holds: a control, or a line or paragraph separator. */
// oxlint-disable-next-line no-control-regex -- the control characters are what it refuses
const LINE_BREAKING = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
/** A client_id a role mapper names: printable ASCII, no space. */
const PRINTABLE = /^[\x21-\x7e]+$/;

/** The ETag of a mapper, which a change and a removal name in `If-Match`. */
export const mapperEtag = (
  mapper: Pick<AdminSchemas.AdminTokenMapper, 'version'>
) => `"${String(mapper.version)}"`;

/** A type's name. Each key is written out, so the catalog check reads it. */
export function useMapperTypeName(): (type: string) => string {
  const { t } = useTranslator();
  return (type) => {
    switch (type) {
      case 'attribute':
        return t('admin.mappers.type.attribute');
      case 'role':
        return t('admin.mappers.type.role');
      case 'group':
        return t('admin.mappers.type.group');
      case 'constant':
        return t('admin.mappers.type.constant');
      case 'audience':
        return t('admin.mappers.type.audience');
      default:
        return type;
    }
  };
}

/** A token's name. Each key is written out, so the catalog check reads it. */
function useTargetName(): (target: string) => string {
  const { t } = useTranslator();
  return (target) => {
    switch (target) {
      case 'access_token':
        return t('admin.mappers.token.access');
      case 'id_token':
        return t('admin.mappers.token.id');
      case 'userinfo':
        return t('admin.mappers.token.userinfo');
      default:
        return target;
    }
  };
}

/** A transform's name. Each key is written out, so the catalog check reads it. */
export function useTransformName(): (transform: string | undefined) => string {
  const { t } = useTranslator();
  return (transform) => {
    switch (transform) {
      case 'trim':
        return t('admin.mappers.transform.trim');
      case 'lowercase':
        return t('admin.mappers.transform.lowercase');
      case 'uppercase':
        return t('admin.mappers.transform.uppercase');
      case 'first':
        return t('admin.mappers.transform.first');
      case undefined:
        return t('admin.mappers.transform.none');
      default:
        return transform;
    }
  };
}

/** The label of a line of a mapper, in its list entry and in its diff. */
function useLineLabel(): (path: LinePath) => string {
  const { t } = useTranslator();
  return (path) => {
    switch (path) {
      case 'attached':
        return t('admin.mappers.field.attached');
      case 'name':
        return t('admin.mappers.field.name');
      case 'type':
        return t('admin.mappers.field.type');
      case 'claim':
        return t('admin.mappers.field.claim');
      case 'tokens':
        return t('admin.mappers.field.tokens');
      case 'attribute':
        return t('admin.mappers.field.attribute');
      case 'transform':
        return t('admin.mappers.field.transform');
      case 'roles':
        return t('admin.mappers.field.roles');
      case 'value':
        return t('admin.mappers.field.value');
      case 'resource':
        return t('admin.mappers.field.resource');
    }
  };
}

/**
 * The lines of a mapper: what it is attached to (when given), its name, then each member of its
 * document, in a fixed order, as the approval page shows them too.
 */
function useMapperLines(): (input: {
  readonly attachment?: MapperAttachment;
  readonly name: string;
  readonly definition: Definition;
}) => MapperLine[] {
  const { t } = useTranslator();
  const typeName = useMapperTypeName();
  const targetName = useTargetName();
  const transformName = useTransformName();
  return ({ attachment, name, definition }) => {
    const lines: MapperLine[] = [];
    if (attachment !== undefined) {
      lines.push({
        path: 'attached',
        value:
          'client_id' in attachment
            ? t('admin.mappers.attached.client', {
                client: attachment.client_id,
              })
            : t('admin.mappers.attached.scope', { scope: attachment.scope }),
      });
    }
    lines.push({ path: 'name', value: name });
    const type = definition['type'];
    lines.push({ path: 'type', value: typeName(String(type)) });
    const claim = definition['claim'];
    if (Array.isArray(claim)) {
      lines.push({ path: 'claim', value: formatClaimPath(claim.map(String)) });
    }
    const tokens = definition['tokens'];
    if (Array.isArray(tokens)) {
      lines.push({
        path: 'tokens',
        value: tokens.map((target) => targetName(String(target))).join(', '),
      });
    }
    switch (type) {
      case 'attribute': {
        lines.push({
          path: 'attribute',
          value: String(definition['attribute']),
        });
        const transform = definition['transform'];
        lines.push({
          path: 'transform',
          value: transformName(
            typeof transform === 'string' ? transform : undefined
          ),
        });
        break;
      }
      case 'role': {
        const client = definition['client'];
        lines.push({
          path: 'roles',
          value:
            typeof client === 'string'
              ? t('admin.mappers.roles.client', { client })
              : t('admin.mappers.roles.realm'),
        });
        break;
      }
      case 'constant':
        lines.push({
          path: 'value',
          value: JSON.stringify(definition['value']) ?? '',
        });
        break;
      case 'audience':
        lines.push({ path: 'resource', value: String(definition['resource']) });
        break;
    }
    return lines;
  };
}

/**
 * Which way a changed line of a mapper moves. What a mapper writes is never
 * known to narrow access: a relying party may grant or refuse on any claim,
 * so a claim taken away can open as much as one added. Every change of what
 * it writes is a loosening, as the server counts it (the realm file's
 * `mappers` section); only its name and its attachment are neutral.
 */
function mapperLineDirection(path: LinePath): DescribedField['direction'] {
  return path === 'name' || path === 'attached' ? 'neutral' : 'loosening';
}

/** Whether two documents hold the same, member by member, whatever their members' order. */
export function sameDocument(a: unknown, b: unknown): boolean {
  const canonical = (value: unknown): string =>
    JSON.stringify(value, (_key, member: unknown) =>
      member !== null && typeof member === 'object' && !Array.isArray(member)
        ? Object.fromEntries(
            Object.entries(member as Record<string, unknown>).sort(([x], [y]) =>
              x < y ? -1 : x > y ? 1 : 0
            )
          )
        : member
    ) ?? 'null';
  return canonical(a) === canonical(b);
}

/** A reserved claim the editor refused, as the server compares it: the name it matched. */
type ReservedMatch = { readonly claim: string } | { readonly prefix: string };

/** Which reserved claim `name` is, compared without case, `_` or `-`; `null` when it is none. */
function reservedMatchOf(name: string): ReservedMatch | null {
  if (!isReservedClaim(name)) return null;
  const folded = foldClaimName(name);
  const claim = RESERVED_CLAIMS.find(
    (reserved) => foldClaimName(reserved) === folded
  );
  if (claim !== undefined) return { claim };
  return {
    prefix:
      RESERVED_CLAIM_PREFIXES.find((prefix) => folded.startsWith(prefix)) ??
      'qauth',
  };
}

/** The editor's fields. */
interface EditorState {
  readonly name: string;
  readonly type: TokenMapperType;
  /** The claim path's names, the claim first. */
  readonly claim: readonly string[];
  readonly tokens: readonly TokenTarget[];
  readonly attribute: string;
  /** The transform, or `''` for none. */
  readonly transform: ClaimTransform | '';
  /** Whether a role mapper writes one client's roles, and the client_id it names. */
  readonly clientRoles: boolean;
  readonly roleClient: string;
  /** A constant's value, as JSON text. */
  readonly value: string;
  readonly resource: string;
}

/** What the editor found wrong, by field. */
type EditorErrors = Partial<
  Record<
    'name' | 'claim' | 'tokens' | 'attribute' | 'client' | 'value' | 'resource',
    string
  >
>;

/** A stored mapper as the editor starts from it; a new one's fields from nothing. */
function editorStateOf(
  mapper: AdminSchemas.AdminTokenMapper | null,
  fields: readonly string[] | null,
  resources: readonly string[] | null
): EditorState {
  const blank: EditorState = {
    name: '',
    type: 'attribute',
    claim: [''],
    tokens: ['access_token', 'id_token'],
    attribute: fields?.[0] ?? '',
    transform: '',
    clientRoles: false,
    roleClient: '',
    value: '',
    resource: resources?.[0] ?? '',
  };
  if (mapper === null) return blank;
  const definition = mapper.definition as unknown as Definition;
  const claim = definition['claim'];
  const tokens = definition['tokens'];
  const client = definition['client'];
  const transform = definition['transform'];
  return {
    ...blank,
    name: mapper.name,
    type: definition['type'] as TokenMapperType,
    claim: Array.isArray(claim) ? claim.map(String) : [''],
    tokens: Array.isArray(tokens) ? (tokens as TokenTarget[]) : blank.tokens,
    attribute:
      typeof definition['attribute'] === 'string'
        ? definition['attribute']
        : '',
    transform:
      typeof transform === 'string' ? (transform as ClaimTransform) : '',
    clientRoles: typeof client === 'string',
    roleClient: typeof client === 'string' ? client : '',
    value:
      definition['value'] === undefined
        ? ''
        : JSON.stringify(definition['value'], null, 2),
    resource:
      typeof definition['resource'] === 'string' ? definition['resource'] : '',
  };
}

/** The document the editor's fields make, or `undefined` when a constant's value is no JSON. */
function definitionOf(state: EditorState): Definition | undefined {
  if (state.type === 'audience')
    return { type: 'audience', resource: state.resource.trim() };
  const base = {
    type: state.type,
    claim: state.claim.map((name) => name.trim()),
    tokens: TOKEN_TARGETS.filter((target) => state.tokens.includes(target)),
  };
  switch (state.type) {
    case 'attribute':
      return {
        ...base,
        attribute: state.attribute.trim(),
        ...(state.transform === '' ? {} : { transform: state.transform }),
      };
    case 'role':
      return state.clientRoles
        ? { ...base, client: state.roleClient.trim() }
        : base;
    case 'group':
      return base;
    case 'constant': {
      try {
        const value: unknown = JSON.parse(state.value);
        return value === null ? undefined : { ...base, value };
      } catch {
        return undefined;
      }
    }
  }
}

/** Every resource is registered: the admin API reads the realm's own registry. */
const ANY_RESOURCE: ReadonlySet<string> = new (class extends Set<string> {
  override has(): boolean {
    return true;
  }
})();

/** What the editor's check found: the document in its canonical form, or why not. */
interface DraftCheck {
  readonly definition: Definition | null;
  readonly errors: EditorErrors;
  readonly reserved: ReservedMatch | null;
}

/**
 * The editor's check of its fields, as the admin API checks a mapper: its name, then its
 * document, with the mapper language's own check (`checkTokenMapper`) against the resources the
 * realm registered and approved, when the console could read them. A claim the server sets
 * itself is named apart, so the editor shows the list of them.
 */
function useDraftCheck(): (
  state: EditorState,
  resources: readonly string[] | null
) => DraftCheck {
  const { t } = useTranslator();
  const problemMessage = (problem: TokenMapperProblem): string => {
    switch (problem.code) {
      case 'invalid_claim':
        return t('admin.mappers.problem.claim', {
          count: MAX_CLAIM_NAME_LENGTH,
        });
      case 'reserved_claim':
        return t('admin.mappers.problem.reserved-claim');
      case 'invalid_tokens':
        return t('admin.mappers.problem.tokens');
      case 'invalid_attribute':
        return t('admin.mappers.problem.attribute');
      case 'reserved_attribute':
        return t('admin.mappers.problem.reserved-attribute');
      case 'invalid_client':
        return t('admin.mappers.problem.client');
      case 'invalid_value':
        return t('admin.mappers.problem.value', {
          count: MAX_CONSTANT_VALUE_LENGTH,
        });
      case 'invalid_resource':
        return t('admin.mappers.problem.resource');
      case 'reserved_audience':
        return t('admin.mappers.problem.reserved-audience');
      case 'unregistered_resource':
        return t('admin.mappers.problem.unregistered');
      default:
        return t('admin.mappers.problem.other');
    }
  };
  const fieldOf = (problem: TokenMapperProblem): keyof EditorErrors => {
    switch (problem.path[0]) {
      case 'claim':
        return 'claim';
      case 'tokens':
        return 'tokens';
      case 'attribute':
      case 'transform':
        return 'attribute';
      case 'client':
        return 'client';
      case 'value':
        return 'value';
      default:
        return 'resource';
    }
  };
  return (state, resources) => {
    const errors: EditorErrors = {};
    const name = state.name.trim();
    if (
      name === '' ||
      name.length > NAME_MAX_LENGTH ||
      LINE_BREAKING.test(name)
    ) {
      errors.name = t('admin.mappers.problem.name', { count: NAME_MAX_LENGTH });
    }
    const first =
      state.type === 'audience' ? '' : (state.claim[0] ?? '').trim();
    const reserved = first === '' ? null : reservedMatchOf(first);
    if (reserved !== null) {
      errors.claim =
        'claim' in reserved
          ? t('admin.mappers.problem.reserved', {
              claim: first,
              reserved: reserved.claim,
            })
          : t('admin.mappers.problem.reserved-prefix', {
              claim: first,
              reserved: reserved.prefix,
            });
    }
    if (
      state.type === 'role' &&
      state.clientRoles &&
      (state.roleClient.trim() === '' ||
        state.roleClient.trim().length > CLIENT_MAX_LENGTH ||
        !PRINTABLE.test(state.roleClient.trim()))
    ) {
      errors.client = t('admin.mappers.problem.client');
    }
    const definition = definitionOf(state);
    if (definition === undefined) {
      errors.value = t('admin.mappers.problem.value', {
        count: MAX_CONSTANT_VALUE_LENGTH,
      });
      return { definition: null, errors, reserved };
    }
    const check = checkTokenMapper(definition, {
      registeredResources:
        resources === null ? ANY_RESOURCE : new Set(resources),
    });
    if (!check.ok) {
      for (const problem of check.problems) {
        const field = fieldOf(problem);
        errors[field] ??= problemMessage(problem);
      }
    }
    return {
      definition:
        check.ok && Object.keys(errors).every((field) => field === 'name')
          ? (check.mapper as unknown as Definition)
          : null,
      errors,
      reserved,
    };
  };
}

/** What a page gives its Mappers tab. */
export interface MappersTabProps {
  readonly panel: MappersPanel;
  readonly view: ConsoleView;
  readonly realmId: string;
  /** This tab again, saying what a change did: where a change's page load goes. */
  readonly hrefOf: (done?: MappersDone) => string;
}

/** The Mappers tab of a client's page or a scope's page. */
export function MappersTab({ panel, view, realmId, hrefOf }: MappersTabProps) {
  const { t } = useTranslator();
  const headingId = useId();
  if (panel.kind !== 'shown') {
    return (
      <section aria-labelledby={headingId} className="flex flex-col gap-3">
        <Heading level={2} id={headingId}>
          {t('admin.mappers.heading')}
        </Heading>
        <ListFailureNotice
          failure={panel}
          refused={t('admin.mappers.refused')}
        />
      </section>
    );
  }
  return (
    <ShownMappers panel={panel} view={view} realmId={realmId} hrefOf={hrefOf} />
  );
}

type ShownPanel = Extract<MappersPanel, { readonly kind: 'shown' }>;

/** Which mapper the editor holds: a new one, or a stored one. */
type Editing = {
  readonly mapper: AdminSchemas.AdminTokenMapper | null;
  readonly key: number;
};

function ShownMappers({
  panel,
  view,
  realmId,
  hrefOf,
}: {
  readonly panel: ShownPanel;
  readonly view: ConsoleView;
  readonly realmId: string;
  readonly hrefOf: (done?: MappersDone) => string;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const lines = useMapperLines();
  const label = useLineLabel();
  const [editing, setEditing] = useState<Editing | null>(null);
  const [removing, setRemoving] =
    useState<AdminSchemas.AdminTokenMapper | null>(null);
  const [moved, setMoved] = useState(false);
  const [draft, setDraft] = useState<Definition | null>(null);
  const review = useAskedReview(view.csrf, (result: RefusedResult) => {
    // The mapper changed or went since the page read it: nothing it shows is current.
    if (result.status === 412 || result.status === 404) setMoved(true);
  });
  const { attachment, mappers, security } = panel;
  const locked = review.open || moved;
  const full = mappers.length >= MAX_TOKEN_MAPPERS_PER_ATTACHMENT;

  /** Review `asked`, then load the tab again, saying `done`. */
  const reviewThenReload = (asked: AskedReview, done: MappersDone) => {
    void review.ask(asked).then((result) => {
      if (result.kind === 'done') window.location.assign(hrefOf(done));
    });
  };

  const fieldsOf = (
    before: readonly MapperLine[],
    after: readonly MapperLine[],
    direction: (path: LinePath) => DescribedField['direction']
  ): DescribedField[] => {
    const paths = [...new Set([...before, ...after].map((line) => line.path))];
    return paths.flatMap((path) => {
      const was = before.find((line) => line.path === path)?.value ?? null;
      const now = after.find((line) => line.path === path)?.value ?? null;
      return was === now
        ? []
        : [
            {
              path,
              label: label(path),
              before: was,
              after: now,
              direction: direction(path),
            },
          ];
    });
  };

  /** Review the addition or the change the editor holds; `false` when it changes nothing. */
  const reviewDraft = (
    mapper: AdminSchemas.AdminTokenMapper | null,
    name: string,
    definition: Definition
  ) => {
    if (mapper === null) {
      const fields = fieldsOf(
        [],
        lines({ attachment, name, definition }),
        mapperLineDirection
      );
      reviewThenReload(
        {
          heading: t('admin.mappers.create.review'),
          note: t('admin.mappers.create.effect'),
          change: describedChange(
            'mappers.create',
            { path: { realmId }, body: { ...attachment, name, definition } },
            security,
            fields
          ),
        },
        'mapper-created'
      );
      return true;
    }
    const stored = mapper.definition as unknown as Definition;
    const patch: Record<string, unknown> = {
      ...(name === mapper.name ? {} : { name }),
      ...(sameDocument(stored, definition) ? {} : { definition }),
    };
    if (Object.keys(patch).length === 0) return false;
    const fields = fieldsOf(
      lines({ name: mapper.name, definition: stored }),
      lines({ name, definition }),
      mapperLineDirection
    );
    reviewThenReload(
      {
        heading: t('admin.mappers.update.review', { mapper: mapper.name }),
        note: t('admin.mappers.update.effect'),
        change: describedChange(
          'mappers.update',
          {
            path: { realmId, mapperId: mapper.id },
            headers: { 'if-match': mapperEtag(mapper) },
            body: patch,
          },
          security,
          fields
        ),
      },
      'mapper-updated'
    );
    return true;
  };

  const reviewRemoval = (mapper: AdminSchemas.AdminTokenMapper) => {
    setRemoving(null);
    const fields = fieldsOf(
      lines({
        attachment,
        name: mapper.name,
        definition: mapper.definition as unknown as Definition,
      }),
      [],
      mapperLineDirection
    );
    reviewThenReload(
      {
        heading: t('admin.mappers.delete.review', { mapper: mapper.name }),
        note: t('admin.mappers.delete.effect'),
        change: describedChange(
          'mappers.delete',
          {
            path: { realmId, mapperId: mapper.id },
            headers: { 'if-match': mapperEtag(mapper) },
          },
          security,
          fields
        ),
      },
      'mapper-deleted'
    );
  };

  const open = (mapper: AdminSchemas.AdminTokenMapper | null) =>
    setEditing((current) => ({ mapper, key: (current?.key ?? 0) + 1 }));
  const close = () => {
    setEditing(null);
    setDraft(null);
  };

  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-4"
      data-mappers
    >
      <Heading level={2} id={headingId}>
        {t('admin.mappers.heading')}
      </Heading>
      <Text>
        {'client_id' in attachment
          ? t('admin.mappers.body.client', { client: attachment.client_id })
          : t('admin.mappers.body.scope', { scope: attachment.scope })}
      </Text>
      {panel.done === null ? null : <MappersDoneNotice done={panel.done} />}
      {moved ? (
        <OutOfDateNotice>
          {t('admin.mappers.moved')}{' '}
          <a href={hrefOf()}>{t('admin.users.moved-action')}</a>
        </OutOfDateNotice>
      ) : null}
      {review.element}
      {mappers.length === 0 ? (
        <Text data-empty>{t('admin.mappers.none')}</Text>
      ) : (
        <ol
          aria-label={t('admin.mappers.list')}
          className="divide-border flex flex-col divide-y"
        >
          {mappers.map((mapper, index) => (
            <MapperEntry
              key={mapper.id}
              mapper={mapper}
              place={index + 1}
              locked={locked}
              onEdit={() => open(mapper)}
              onRemove={() => setRemoving(mapper)}
            />
          ))}
        </ol>
      )}
      {panel.more ? <Text>{t('admin.mappers.more')}</Text> : null}
      {editing === null ? (
        <div className="flex flex-col gap-2">
          <div>
            <Button
              type="button"
              disabled={locked || full}
              onClick={() => open(null)}
            >
              {t('admin.mappers.create.open')}
            </Button>
          </div>
          {full ? (
            <Text className="text-muted-foreground text-sm">
              {t('admin.mappers.full', {
                count: MAX_TOKEN_MAPPERS_PER_ATTACHMENT,
              })}
            </Text>
          ) : null}
        </div>
      ) : (
        <MapperForm
          key={editing.key}
          mapper={editing.mapper}
          panel={panel}
          locked={locked}
          onDraft={setDraft}
          onReview={(name, definition) =>
            reviewDraft(editing.mapper, name, definition)
          }
          onCancel={close}
        />
      )}
      <MapperPreview
        view={view}
        realmId={realmId}
        mappers={mappers}
        editing={editing !== null}
        draft={draft}
      />
      {removing === null ? null : (
        <ConfirmDialog
          title={t('admin.mappers.delete.confirm-title', {
            mapper: removing.name,
          })}
          phrase={removing.name}
          confirmLabel={t('admin.mappers.delete.confirm')}
          onConfirm={() => reviewRemoval(removing)}
          onCancel={() => setRemoving(null)}
        >
          <p>{t('admin.mappers.delete.effect')}</p>
        </ConfirmDialog>
      )}
    </section>
  );
}

/** One mapper of the list: its place in the order, what it writes and from what, and its actions. */
function MapperEntry({
  mapper,
  place,
  locked,
  onEdit,
  onRemove,
}: {
  readonly mapper: AdminSchemas.AdminTokenMapper;
  readonly place: number;
  readonly locked: boolean;
  readonly onEdit: () => void;
  readonly onRemove: () => void;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const lines = useMapperLines();
  const label = useLineLabel();
  const shown = lines({
    name: mapper.name,
    definition: mapper.definition as unknown as Definition,
  })
    // The heading names it.
    .filter((line) => line.path !== 'name');
  return (
    <li className="flex flex-col gap-2 py-3" data-mapper={mapper.id}>
      <Heading level={3} id={headingId} className="wrap-anywhere">
        {t('admin.mappers.entry', { count: place, mapper: mapper.name })}
      </Heading>
      <KeyValueList
        aria-labelledby={headingId}
        items={shown.map((line) => ({
          key: line.path,
          label: label(line.path),
          value: <span className="wrap-anywhere">{line.value}</span>,
          mono:
            line.path === 'claim' ||
            line.path === 'value' ||
            line.path === 'resource',
        }))}
      />
      <div className="flex flex-wrap gap-2">
        <Button
          type="button"
          variant="outline"
          disabled={locked}
          onClick={onEdit}
          aria-label={t('admin.mappers.edit-label', { mapper: mapper.name })}
        >
          {t('admin.mappers.edit')}
        </Button>
        <Button
          type="button"
          variant="outline"
          disabled={locked}
          onClick={onRemove}
          aria-label={t('admin.mappers.delete.open-label', {
            mapper: mapper.name,
          })}
        >
          {t('admin.mappers.delete.open')}
        </Button>
      </div>
    </li>
  );
}

/** The claims no mapper writes, as the server compares them: the shared list, and its prefixes. */
function ReservedClaims({ open }: { readonly open: boolean }) {
  const { t } = useTranslator();
  return (
    // Opened again whenever the editor refuses a reserved claim.
    <details
      key={open ? 'open' : 'closed'}
      open={open}
      className="text-sm"
      data-reserved-claims
    >
      <summary className="text-primary-text cursor-pointer underline-offset-4 hover:underline">
        {t('admin.mappers.reserved.summary')}
      </summary>
      <div className="flex flex-col gap-2 pt-2">
        <Text className="text-sm">{t('admin.mappers.reserved.body')}</Text>
        <ul
          aria-label={t('admin.mappers.reserved.list')}
          className="flex flex-wrap gap-x-3 gap-y-1"
        >
          {RESERVED_CLAIMS.map((claim) => (
            <li key={claim}>
              <code className="font-mono">{claim}</code>
            </li>
          ))}
        </ul>
        <Text className="text-sm">
          {t('admin.mappers.reserved.prefixes', {
            prefixes: RESERVED_CLAIM_PREFIXES.join(', '),
          })}
        </Text>
      </div>
    </details>
  );
}

/**
 * The editor of a mapper: its name; its type and its source (an attribute of the realm's user
 * profile schema and its transform, the realm roles or one client's, the groups, a JSON value, or
 * a resource the realm registered and approved); the claim path it writes, of one to four names;
 * and the tokens it writes to. Review checks the mapper as the admin API does, then opens its
 * diff; a reserved claim is refused here, with the list of them.
 */
function MapperForm({
  mapper,
  panel,
  locked,
  onDraft,
  onReview,
  onCancel,
}: {
  readonly mapper: AdminSchemas.AdminTokenMapper | null;
  readonly panel: ShownPanel;
  readonly locked: boolean;
  /** Hears the document the fields make whenever they change: `null` while it is not one. */
  readonly onDraft: (definition: Definition | null) => void;
  /** Opens the review; answers `false` when the mapper would not change. */
  readonly onReview: (name: string, definition: Definition) => boolean;
  readonly onCancel: () => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const typeName = useMapperTypeName();
  const targetName = useTargetName();
  const transformName = useTransformName();
  const check = useDraftCheck();
  const { fields, resources } = panel;
  const [state, setState] = useState<EditorState>(() =>
    editorStateOf(mapper, fields, resources)
  );
  const [errors, setErrors] = useState<EditorErrors>({});
  const [reservedShown, setReservedShown] = useState(false);
  const [unchanged, setUnchanged] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const set = (change: Partial<EditorState>) =>
    setState((current) => ({ ...current, ...change }));

  // The editor takes the focus when it opens, so a keyboard reaches its first field.
  useEffect(() => {
    formRef.current?.focus();
  }, []);

  // The preview reads the document the fields make, while they make one.
  const draft = check(state, resources).definition;
  const draftKey = JSON.stringify(draft);
  useEffect(() => {
    onDraft(draftKey === 'null' ? null : (JSON.parse(draftKey) as Definition));
  }, [draftKey, onDraft]);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (locked) return;
    const found = check(state, resources);
    setErrors(found.errors);
    setReservedShown(found.reserved !== null);
    if (Object.keys(found.errors).length > 0 || found.definition === null)
      return;
    setUnchanged(!onReview(state.name.trim(), found.definition));
  };

  const claimPath = state.claim.map((name) => name.trim());
  const writes = state.type !== 'audience';
  return (
    <form
      ref={formRef}
      tabIndex={-1}
      className="rounded-surface border-border flex flex-col gap-4 border p-4 outline-none"
      onSubmit={submit}
      noValidate
      aria-labelledby={`${id}-heading`}
      data-mapper-form
    >
      <Heading level={3} id={`${id}-heading`}>
        {mapper === null
          ? t('admin.mappers.create.heading')
          : t('admin.mappers.update.heading', { mapper: mapper.name })}
      </Heading>
      <TextField
        id={`${id}-name`}
        label={t('admin.mappers.field.name')}
        value={state.name}
        onChange={(name) => set({ name })}
        maxLength={NAME_MAX_LENGTH}
        help={t('admin.mappers.name-help')}
        error={errors.name}
      />
      <NativeSelect
        label={t('admin.mappers.field.type')}
        value={state.type}
        onChange={(type) => set({ type: type as TokenMapperType })}
        options={TOKEN_MAPPER_TYPES.map((type) => ({
          value: type,
          label: typeName(type),
        }))}
        description={t('admin.mappers.type-help')}
      />
      <MapperSource
        id={id}
        state={state}
        set={set}
        errors={errors}
        panel={panel}
      />
      {writes ? (
        <fieldset
          className="flex flex-col gap-3"
          aria-describedby={`${id}-claim-help`}
        >
          <legend className="text-foreground mb-1 font-semibold">
            {t('admin.mappers.field.claim')}
          </legend>
          <p id={`${id}-claim-help`} className="text-muted-foreground text-sm">
            {t('admin.mappers.claim-help', { count: MAX_CLAIM_PATH_DEPTH })}
          </p>
          {state.claim.map((name, index) =>
            index === 0 ? (
              <TextField
                key="claim"
                id={`${id}-claim-0`}
                label={t('admin.mappers.claim.name')}
                value={name}
                onChange={(value) =>
                  set({
                    claim: state.claim.map((entry, at) =>
                      at === 0 ? value : entry
                    ),
                  })
                }
                maxLength={MAX_CLAIM_NAME_LENGTH}
                error={errors.claim}
                mono
              />
            ) : (
              <div
                key={index}
                className="flex flex-wrap items-end gap-2"
                data-claim-member={index}
              >
                <div className="flex min-w-0 grow flex-col gap-1.5">
                  <Label htmlFor={`${id}-claim-${index}`}>
                    {t('admin.mappers.claim.member', { count: index })}
                  </Label>
                  <Input
                    id={`${id}-claim-${index}`}
                    value={name}
                    maxLength={MAX_CLAIM_NAME_LENGTH}
                    autoComplete="off"
                    spellCheck={false}
                    onChange={(event) =>
                      set({
                        claim: state.claim.map((entry, at) =>
                          at === index ? event.target.value : entry
                        ),
                      })
                    }
                    aria-invalid={errors.claim === undefined ? undefined : true}
                    className="font-mono sm:max-w-96"
                  />
                </div>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() =>
                    set({ claim: state.claim.filter((_, at) => at !== index) })
                  }
                  aria-label={t('admin.mappers.claim.remove-label', {
                    count: index,
                  })}
                >
                  {t('admin.mappers.claim.remove')}
                </Button>
              </div>
            )
          )}
          <div>
            <Button
              type="button"
              variant="outline"
              disabled={state.claim.length >= MAX_CLAIM_PATH_DEPTH}
              onClick={() => set({ claim: [...state.claim, ''] })}
            >
              {t('admin.mappers.claim.add')}
            </Button>
          </div>
          {claimPath.every((name) => name !== '') ? (
            <Text className="text-sm" data-claim-path>
              {t('admin.mappers.claim.writes')}{' '}
              <code className="font-mono wrap-anywhere">
                {formatClaimPath(claimPath)}
              </code>
            </Text>
          ) : null}
          <ReservedClaims open={reservedShown} />
        </fieldset>
      ) : null}
      {writes ? (
        <fieldset
          className="flex flex-col gap-2"
          aria-describedby={`${id}-tokens-help`}
        >
          <legend className="text-foreground mb-1 font-semibold">
            {t('admin.mappers.field.tokens')}
          </legend>
          <p id={`${id}-tokens-help`} className="text-muted-foreground text-sm">
            {errors.tokens === undefined ? (
              t('admin.mappers.tokens-help')
            ) : (
              <span className="text-destructive">{errors.tokens}</span>
            )}
          </p>
          {TOKEN_TARGETS.map((target) => (
            <NativeCheckbox
              key={target}
              checked={state.tokens.includes(target)}
              onChange={(checked) =>
                set({
                  tokens: checked
                    ? [...state.tokens, target]
                    : state.tokens.filter((entry) => entry !== target),
                })
              }
            >
              {targetName(target)}
            </NativeCheckbox>
          ))}
        </fieldset>
      ) : null}
      {state.type === 'attribute' ? (
        <NativeSelect
          label={t('admin.mappers.field.transform')}
          value={state.transform}
          onChange={(transform) =>
            set({ transform: transform as ClaimTransform | '' })
          }
          options={[
            { value: '', label: transformName(undefined) },
            ...CLAIM_TRANSFORMS.map((transform) => ({
              value: transform,
              label: transformName(transform),
            })),
          ]}
        />
      ) : null}
      {unchanged ? (
        <p role="status" className="text-muted-foreground text-sm">
          {t('admin.realm-roles.unchanged')}
        </p>
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={locked}>
          {t('admin.administration.review')}
        </Button>
        <Button
          type="button"
          variant="outline"
          disabled={locked}
          onClick={onCancel}
        >
          {t('admin.administration.cancel')}
        </Button>
      </div>
    </form>
  );
}

/** Where a mapper's value comes from, by its type. */
function MapperSource({
  id,
  state,
  set,
  errors,
  panel,
}: {
  readonly id: string;
  readonly state: EditorState;
  readonly set: (change: Partial<EditorState>) => void;
  readonly errors: EditorErrors;
  readonly panel: ShownPanel;
}) {
  const { t } = useTranslator();
  const { fields, resources } = panel;
  switch (state.type) {
    case 'attribute':
      return fields !== null &&
        fields.length > 0 &&
        (state.attribute === '' || fields.includes(state.attribute)) ? (
        <NativeSelect
          label={t('admin.mappers.field.attribute')}
          value={state.attribute}
          onChange={(attribute) => set({ attribute })}
          options={[
            // No field picked yet (a mapper of another type switched to
            // attribute): a placeholder, so the first field is never shown
            // as chosen while none is.
            ...(state.attribute === ''
              ? [
                  {
                    value: '',
                    label: t('admin.mappers.attribute-pick'),
                    disabled: true,
                  },
                ]
              : []),
            ...fields.map((field) => ({ value: field, label: field })),
          ]}
          description={t('admin.mappers.attribute-help')}
          {...(errors.attribute === undefined
            ? {}
            : { error: errors.attribute })}
        />
      ) : (
        <TextField
          id={`${id}-attribute`}
          label={t('admin.mappers.field.attribute')}
          value={state.attribute}
          onChange={(attribute) => set({ attribute })}
          maxLength={64}
          help={
            fields === null
              ? t('admin.mappers.attribute-typed')
              : fields.length === 0
                ? t('admin.mappers.attribute-none')
                : t('admin.mappers.attribute-help')
          }
          error={errors.attribute}
          mono
        />
      );
    case 'role':
      return (
        <fieldset className="flex flex-col gap-3">
          <legend className="text-foreground mb-1 font-semibold">
            {t('admin.mappers.field.roles')}
          </legend>
          <Choice
            id={`${id}-realm-roles`}
            name={`${id}-roles`}
            checked={!state.clientRoles}
            onChange={() => set({ clientRoles: false })}
          >
            {t('admin.mappers.roles.realm-option')}
          </Choice>
          <Choice
            id={`${id}-client-roles`}
            name={`${id}-roles`}
            checked={state.clientRoles}
            onChange={() => set({ clientRoles: true })}
          >
            {t('admin.mappers.roles.client-option')}
          </Choice>
          {state.clientRoles ? (
            <TextField
              id={`${id}-role-client`}
              label={t('admin.mappers.roles.client-field')}
              value={state.roleClient}
              onChange={(roleClient) => set({ roleClient })}
              maxLength={CLIENT_MAX_LENGTH}
              help={t('admin.mappers.roles.client-help')}
              error={errors.client}
              mono
            />
          ) : null}
        </fieldset>
      );
    case 'group':
      return <Text className="text-sm">{t('admin.mappers.group-help')}</Text>;
    case 'constant':
      return (
        <div className="flex flex-col gap-1.5">
          <Label htmlFor={`${id}-value`}>
            {t('admin.mappers.field.value')}
          </Label>
          <textarea
            id={`${id}-value`}
            value={state.value}
            spellCheck={false}
            maxLength={MAX_CONSTANT_VALUE_LENGTH * 2}
            onChange={(event) => set({ value: event.target.value })}
            aria-describedby={
              errors.value === undefined
                ? `${id}-value-help`
                : `${id}-value-error ${id}-value-help`
            }
            aria-invalid={errors.value === undefined ? undefined : true}
            className="rounded-control border-input bg-background text-foreground min-h-24 w-full max-w-full border px-2 py-1 font-mono text-sm sm:max-w-xl"
          />
          {errors.value === undefined ? null : (
            <p id={`${id}-value-error`} className="text-destructive text-sm">
              {errors.value}
            </p>
          )}
          <p id={`${id}-value-help`} className="text-muted-foreground text-sm">
            {t('admin.mappers.value-help', {
              count: MAX_CONSTANT_VALUE_LENGTH,
            })}
          </p>
        </div>
      );
    case 'audience':
      return resources === null ? (
        <TextField
          id={`${id}-resource`}
          label={t('admin.mappers.field.resource')}
          value={state.resource}
          onChange={(resource) => set({ resource })}
          maxLength={RESOURCE_MAX_LENGTH}
          help={t('admin.mappers.resource-typed')}
          error={errors.resource}
          mono
        />
      ) : resources.length === 0 ? (
        <Alert variant="info">{t('admin.mappers.resource-none')}</Alert>
      ) : (
        <NativeSelect
          label={t('admin.mappers.field.resource')}
          value={resources.includes(state.resource) ? state.resource : ''}
          onChange={(resource) => set({ resource })}
          options={[
            ...(resources.includes(state.resource)
              ? []
              : [
                  {
                    value: '',
                    label: t('admin.mappers.resource-pick'),
                    disabled: true,
                  },
                ]),
            ...resources.map((resource) => ({
              value: resource,
              label: resource,
            })),
          ]}
          description={t('admin.mappers.resource-help')}
          {...(errors.resource === undefined ? {} : { error: errors.resource })}
        />
      );
  }
}

/** What the change before this page load did. Each key is written out, so the catalog check reads it. */
function MappersDoneNotice({ done }: { readonly done: MappersDone }) {
  const { t } = useTranslator();
  switch (done) {
    case 'mapper-created':
      return <ChangeOutcome>{t('admin.mappers.done.created')}</ChangeOutcome>;
    case 'mapper-updated':
      return <ChangeOutcome>{t('admin.mappers.done.updated')}</ChangeOutcome>;
    case 'mapper-deleted':
      return <ChangeOutcome>{t('admin.mappers.done.deleted')}</ChangeOutcome>;
  }
}

/** The value of the preview's mapper choice that names the mapper in the editor. */
const DRAFT = 'editor';

/** An account as the preview's search names it: its name and address, or its id. */
function accountText(account: PreviewAccount): string {
  if (account.name !== null && account.address !== null) {
    return `${account.name} (${account.address})`;
  }
  return account.name ?? account.address ?? account.id;
}

/**
 * The preview: a mapper, the one in the editor or a saved one, run for an account of the realm
 * (`mappers.dryRun`), which shows the claims it would add to the access token, the ID token and
 * userinfo, and the audience it would add. Claims only, never a token; it changes nothing.
 */
function MapperPreview({
  view,
  realmId,
  mappers,
  editing,
  draft,
}: {
  readonly view: ConsoleView;
  readonly realmId: string;
  readonly mappers: readonly AdminSchemas.AdminTokenMapper[];
  /** Whether the editor is open: its mapper may be previewed. */
  readonly editing: boolean;
  /** The document the editor's fields make; `null` while they make none. */
  readonly draft: Definition | null;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [picked, setPicked] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [accounts, setAccounts] = useState<{
    readonly accounts: readonly PreviewAccount[];
    readonly more: boolean;
  } | null>(null);
  const [account, setAccount] = useState<PreviewAccount | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [shown, setShown] = useState<{
    readonly account: PreviewAccount;
    readonly mapper: string;
    readonly claims: AdminSchemas.AdminTokenMapperDryRun;
  } | null>(null);

  const choices: NativeOption[] = [
    ...(editing
      ? [
          {
            value: DRAFT,
            label:
              draft === null
                ? t('admin.mappers.preview.draft-incomplete')
                : t('admin.mappers.preview.draft'),
            disabled: draft === null,
          },
        ]
      : []),
    ...mappers.map((mapper) => ({ value: mapper.id, label: mapper.name })),
  ];
  // The editor's mapper while the editor is open, else the first saved one, unless one was picked.
  const fallback = editing && draft !== null ? DRAFT : (mappers[0]?.id ?? '');
  const chosen =
    picked !== null &&
    choices.some(
      (choice) => choice.value === picked && choice.disabled !== true
    )
      ? picked
      : fallback;
  const definition =
    chosen === DRAFT
      ? draft
      : ((mappers.find((mapper) => mapper.id === chosen)
          ?.definition as unknown as Definition | undefined) ?? null);
  const chosenName =
    chosen === DRAFT
      ? t('admin.mappers.preview.draft')
      : (mappers.find((mapper) => mapper.id === chosen)?.name ?? '');

  /** What a refused or failed answer says. */
  const failure = (
    answer: Exclude<MapperPreviewAnswer, { kind: 'accounts' | 'claims' }>
  ) => {
    if (answer.kind === 'signedOut') {
      window.location.assign('/signed-out');
      return t('admin.step-up.signed-out');
    }
    if (answer.kind === 'failed') return t('admin.mappers.preview.failed');
    if (answer.status === 403) return t('admin.mappers.preview.forbidden');
    if (answer.status === 404) return t('admin.mappers.preview.gone');
    return t('admin.mappers.preview.refused', {
      reason:
        answer.errors.map((field) => field.message).join('; ') ||
        (answer.code ?? ''),
    });
  };

  const find = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const answer = await postAction<MapperPreviewAnswer>(
        MAPPER_PREVIEW_ACTION_PATH,
        {
          csrf: view.csrf,
          realmId,
          q: query.trim(),
        }
      );
      if (answer.kind === 'accounts') {
        setAccounts({ accounts: answer.accounts, more: answer.more });
        setAccount(
          answer.accounts.length === 1 ? (answer.accounts[0] ?? null) : null
        );
      } else if (answer.kind !== 'claims') {
        setError(failure(answer));
      }
    } catch {
      setError(t('admin.mappers.preview.failed'));
    } finally {
      setBusy(false);
    }
  };

  const run = async () => {
    if (account === null || definition === null) return;
    setBusy(true);
    setError(null);
    setShown(null);
    try {
      const answer = await postAction<MapperPreviewAnswer>(
        MAPPER_PREVIEW_ACTION_PATH,
        {
          csrf: view.csrf,
          realmId,
          userId: account.id,
          definition,
        }
      );
      if (answer.kind === 'claims') {
        setShown({ account, mapper: chosenName, claims: answer.claims });
      } else if (answer.kind !== 'accounts') {
        setError(failure(answer));
      }
    } catch {
      setError(t('admin.mappers.preview.failed'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      aria-labelledby={`${id}-heading`}
      className="rounded-surface border-border flex flex-col gap-4 border p-4"
      data-mapper-preview
    >
      <Heading level={3} id={`${id}-heading`}>
        {t('admin.mappers.preview.heading')}
      </Heading>
      <Text>{t('admin.mappers.preview.body')}</Text>
      <noscript>
        <Alert variant="info">{t('admin.mappers.preview.needs-script')}</Alert>
      </noscript>
      {choices.length === 0 ? (
        <Text>{t('admin.mappers.preview.no-mapper')}</Text>
      ) : (
        <NativeSelect
          label={t('admin.mappers.preview.mapper')}
          value={chosen}
          onChange={setPicked}
          options={choices}
        />
      )}
      <form
        role="search"
        aria-label={t('admin.mappers.preview.search')}
        onSubmit={(event) => void find(event)}
        className="flex flex-col gap-1.5"
      >
        <Label htmlFor={`${id}-q`}>{t('admin.mappers.preview.query')}</Label>
        <div className="flex flex-wrap items-start gap-2">
          <Input
            id={`${id}-q`}
            type="search"
            value={query}
            autoComplete="off"
            spellCheck={false}
            maxLength={255}
            onChange={(event) => setQuery(event.target.value)}
            aria-describedby={`${id}-q-help`}
            className="sm:max-w-96"
          />
          <Button type="submit" variant="outline" disabled={busy}>
            {t('admin.mappers.preview.find')}
          </Button>
        </div>
        <p id={`${id}-q-help`} className="text-muted-foreground text-sm">
          {t('admin.mappers.preview.query-help')}
        </p>
      </form>
      {accounts === null ? null : accounts.accounts.length === 0 ? (
        <Text data-empty>{t('admin.mappers.preview.no-account')}</Text>
      ) : (
        <fieldset className="flex flex-col gap-2">
          <legend className="text-foreground mb-1 font-semibold">
            {t('admin.mappers.preview.accounts')}
          </legend>
          {accounts.accounts.map((found) => (
            <Choice
              key={found.id}
              id={`${id}-account-${found.id}`}
              name={`${id}-account`}
              checked={account?.id === found.id}
              onChange={() => setAccount(found)}
            >
              {found.enabled
                ? accountText(found)
                : t('admin.mappers.preview.disabled', {
                    account: accountText(found),
                  })}
            </Choice>
          ))}
          {accounts.more ? (
            <Text className="text-sm">
              {t('admin.mappers.preview.more', {
                count: accounts.accounts.length,
              })}
            </Text>
          ) : null}
        </fieldset>
      )}
      <div>
        <Button
          type="button"
          disabled={busy || account === null || definition === null}
          onClick={() => void run()}
        >
          {t('admin.mappers.preview.run')}
        </Button>
      </div>
      {error === null ? null : <Alert variant="error">{error}</Alert>}
      <div aria-live="polite" className="flex flex-col gap-3">
        {shown === null ? null : (
          <PreviewClaims
            account={shown.account}
            mapper={shown.mapper}
            claims={shown.claims}
          />
        )}
      </div>
    </section>
  );
}

/** What a dry run answered: the claims by token, and the audience. Never a token. */
function PreviewClaims({
  account,
  mapper,
  claims,
}: {
  readonly account: PreviewAccount;
  readonly mapper: string;
  readonly claims: AdminSchemas.AdminTokenMapperDryRun;
}) {
  const { t } = useTranslator();
  const targetName = useTargetName();
  const blocks: readonly {
    readonly key: string;
    readonly label: string;
    readonly value: Record<string, unknown>;
  }[] = [
    {
      key: 'access_token',
      label: targetName('access_token'),
      value: claims.accessToken,
    },
    { key: 'id_token', label: targetName('id_token'), value: claims.idToken },
    { key: 'userinfo', label: targetName('userinfo'), value: claims.userinfo },
  ];
  return (
    <div className="flex flex-col gap-3" data-preview-claims>
      <Heading level={4}>
        {t('admin.mappers.preview.result', {
          mapper,
          account: accountText(account),
        })}
      </Heading>
      <Text className="text-muted-foreground text-sm">
        {t('admin.mappers.preview.claims-only')}
      </Text>
      {blocks.map((block) => (
        <div
          key={block.key}
          className="flex flex-col gap-1"
          data-preview-token={block.key}
        >
          <Text className="font-semibold">{block.label}</Text>
          {Object.keys(block.value).length === 0 ? (
            <Text className="text-sm">
              {t('admin.mappers.preview.nothing')}
            </Text>
          ) : (
            <pre className="bg-muted rounded-control overflow-x-auto p-2 text-sm">
              <code className="font-mono">
                {JSON.stringify(block.value, null, 2)}
              </code>
            </pre>
          )}
        </div>
      ))}
      <div className="flex flex-col gap-1" data-preview-token="aud">
        <Text className="font-semibold">
          {t('admin.mappers.preview.audience')}
        </Text>
        {claims.audiences.length === 0 ? (
          <Text className="text-sm">
            {t('admin.mappers.preview.no-audience')}
          </Text>
        ) : (
          <ul className="flex flex-col gap-1">
            {claims.audiences.map((audience) => (
              <li key={audience}>
                <code className="font-mono break-all">{audience}</code>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
