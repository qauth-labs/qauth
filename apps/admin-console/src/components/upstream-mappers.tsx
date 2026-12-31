import type { AdminSchemas } from '@qauth-labs/admin';
import {
  checkUpstreamClaimMapper,
  CLAIM_TRANSFORMS,
  type ClaimTransform,
  DEFAULT_UPSTREAM_CLAIM_MAPPERS,
  formatClaimPath,
  MAX_CLAIM_NAME_LENGTH,
  MAX_CLAIM_PATH_DEPTH,
  MAX_UPSTREAM_MAPPERS_PER_PROVIDER,
  type UpstreamClaimMapper,
  type UpstreamClaimMapperProblem,
} from '@qauth-labs/shared-claim-mappers';
import { Button, Heading, KeyValueList, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { ConfirmDialog } from '@qauth-labs/ui/interactive';
import { type FormEvent, useEffect, useId, useRef, useState } from 'react';

import type { SecurityMap } from '../server/administration';
import type { ConsoleView } from '../server/console-data';
import type {
  IdentityProviderDone,
  ProviderMappersPanel,
} from '../server/identity-providers';
import {
  describedChange,
  type DescribedField,
  ListFailureNotice,
  NativeSelect,
  OutOfDateNotice,
  type RefusedResult,
} from './administration';
import { type AskedReview, useAskedReview } from './client-review';
import { sameDocument, useTransformName } from './mappers';
import { TextField } from './scopes';

/**
 * THE MAPPERS TAB OF AN IDENTITY PROVIDER (#714, ADR-020 §3, ADR-019 Decision
 * 7): which claims of the provider become attributes of the accounts that
 * sign in through it (#713). A mapper reads one claim and writes one field of
 * the realm's user profile schema. It never writes an identifier, a role, a
 * group or a verified flag: the editor checks its document with the mapper
 * language itself (`@qauth-labs/shared-claim-mappers`), as the admin API
 * does, before anything is sent.
 *
 * - The list shows the mappers in the order they apply: of two that write one
 *   field, the first that gives a value wins. The default mappers apply where
 *   no mapper writes their field.
 * - Adding, changing and removing one are security operations: each shows its
 *   diff, then the step-up and its passkey approval. A change and a removal
 *   name the version the page read (`If-Match`).
 */

type Mapper = AdminSchemas.AdminUpstreamProviderMapper;
type MapperDone = Extract<IdentityProviderDone, `mapper-${string}`>;

/** The longest name of a mapper. */
const NAME_MAX_LENGTH = 100;
/** A character no one-line name holds: a control, or a line or paragraph separator. */
const LINE_BREAKING = /[\p{Cc}\p{Zl}\p{Zp}]/u;

/** The ETag of a mapper, which a change and a removal name in `If-Match`. */
const etagOf = (mapper: Pick<Mapper, 'version'>) =>
  `"${String(mapper.version)}"`;

/** One line of a mapper, as its list entry and its diff show it. */
interface MapperLine {
  readonly path: 'name' | 'claim' | 'attribute' | 'transform';
  readonly label: string;
  readonly value: string;
}

/** The lines of a mapper: its name, the claim it reads, the field it writes and its transform. */
function useMapperLines(): (
  name: string,
  definition: UpstreamClaimMapper
) => MapperLine[] {
  const { t } = useTranslator();
  const transformName = useTransformName();
  return (name, definition) => [
    { path: 'name', label: t('admin.mappers.field.name'), value: name },
    {
      path: 'claim',
      label: t('admin.providers.mappers.field.claim'),
      value: formatClaimPath(definition.claim),
    },
    {
      path: 'attribute',
      label: t('admin.mappers.field.attribute'),
      value: definition.attribute,
    },
    {
      path: 'transform',
      label: t('admin.mappers.field.transform'),
      value: transformName(definition.transform),
    },
  ];
}

/** The document of a stored mapper, as the mapper language reads one. */
const definitionOf = (mapper: Mapper) =>
  mapper.definition as UpstreamClaimMapper;

/** What the page gives its Mappers tab. */
export interface ProviderMappersTabProps {
  readonly panel: ProviderMappersPanel;
  readonly view: ConsoleView;
  readonly realmId: string;
  /** The provider's type. */
  readonly provider: string;
  readonly security: SecurityMap;
  /** This tab again, saying what a change did: where a change's page load goes. */
  readonly hrefOf: (done?: MapperDone) => string;
}

/** The Mappers tab of a provider's page. */
export function ProviderMappersTab({
  panel,
  ...props
}: ProviderMappersTabProps) {
  const { t } = useTranslator();
  const headingId = useId();
  if (panel.kind !== 'shown') {
    return (
      <section aria-labelledby={headingId} className="flex flex-col gap-3">
        <Heading level={2} id={headingId}>
          {t('admin.providers.mappers.heading')}
        </Heading>
        <ListFailureNotice
          failure={panel}
          refused={t('admin.providers.mappers.refused')}
        />
      </section>
    );
  }
  return <ShownMappers panel={panel} {...props} />;
}

type ShownPanel = Extract<ProviderMappersPanel, { readonly kind: 'shown' }>;

/** Which mapper the editor holds: a new one, or a stored one. */
type Editing = { readonly mapper: Mapper | null; readonly key: number };

function ShownMappers({
  panel,
  view,
  realmId,
  provider,
  security,
  hrefOf,
}: Omit<ProviderMappersTabProps, 'panel'> & { readonly panel: ShownPanel }) {
  const { t } = useTranslator();
  const headingId = useId();
  const linesOf = useMapperLines();
  const [editing, setEditing] = useState<Editing | null>(null);
  const [removing, setRemoving] = useState<Mapper | null>(null);
  const [moved, setMoved] = useState(false);
  const review = useAskedReview(view.csrf, (result: RefusedResult) => {
    // The mapper changed or went since the page read it: nothing it shows is current.
    if (result.status === 412 || result.status === 404) setMoved(true);
  });
  const { mappers } = panel;
  const locked = review.open || moved;
  const full = mappers.length >= MAX_UPSTREAM_MAPPERS_PER_PROVIDER;

  const reviewThenReload = (asked: AskedReview, done: MapperDone) => {
    void review.ask(asked).then((result) => {
      if (result.kind === 'done') window.location.assign(hrefOf(done));
    });
  };

  /** The lines that change, as a diff shows them: what a mapper writes loosens, as the server counts it. */
  const fieldsOf = (
    before: readonly MapperLine[],
    after: readonly MapperLine[]
  ): DescribedField[] =>
    (after.length > 0 ? after : before).flatMap(({ path, label }) => {
      const was = before.find((line) => line.path === path)?.value ?? null;
      const now = after.find((line) => line.path === path)?.value ?? null;
      return was === now
        ? []
        : [
            {
              path,
              label,
              before: was,
              after: now,
              direction: path === 'name' ? 'neutral' : 'loosening',
            },
          ];
    });

  /** Review the addition or the change the editor holds; `false` when it changes nothing. */
  const reviewDraft = (
    mapper: Mapper | null,
    name: string,
    definition: UpstreamClaimMapper
  ) => {
    if (mapper === null) {
      reviewThenReload(
        {
          heading: t('admin.mappers.create.review'),
          note: t('admin.providers.mappers.create.effect'),
          change: describedChange(
            'upstreamProviders.mappers.create',
            { path: { realmId, provider }, body: { name, definition } },
            security,
            fieldsOf([], linesOf(name, definition))
          ),
        },
        'mapper-created'
      );
      return true;
    }
    const patch = {
      ...(name === mapper.name ? {} : { name }),
      ...(sameDocument(mapper.definition, definition) ? {} : { definition }),
    };
    if (Object.keys(patch).length === 0) return false;
    reviewThenReload(
      {
        heading: t('admin.mappers.update.review', { mapper: mapper.name }),
        note: t('admin.providers.mappers.update.effect'),
        change: describedChange(
          'upstreamProviders.mappers.update',
          {
            path: { realmId, provider, mapperId: mapper.id },
            headers: { 'if-match': etagOf(mapper) },
            body: patch,
          },
          security,
          fieldsOf(
            linesOf(mapper.name, definitionOf(mapper)),
            linesOf(name, definition)
          )
        ),
      },
      'mapper-updated'
    );
    return true;
  };

  const reviewRemoval = (mapper: Mapper) => {
    setRemoving(null);
    reviewThenReload(
      {
        heading: t('admin.mappers.delete.review', { mapper: mapper.name }),
        note: t('admin.providers.mappers.delete.effect'),
        change: describedChange(
          'upstreamProviders.mappers.delete',
          {
            path: { realmId, provider, mapperId: mapper.id },
            headers: { 'if-match': etagOf(mapper) },
          },
          security,
          fieldsOf(linesOf(mapper.name, definitionOf(mapper)), [])
        ),
      },
      'mapper-deleted'
    );
  };

  const open = (mapper: Mapper | null) =>
    setEditing((current) => ({ mapper, key: (current?.key ?? 0) + 1 }));

  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-4"
      data-provider-mappers
    >
      <Heading level={2} id={headingId}>
        {t('admin.providers.mappers.heading')}
      </Heading>
      <Text>{t('admin.providers.mappers.body')}</Text>
      {moved ? (
        <OutOfDateNotice>
          {t('admin.mappers.moved')}{' '}
          <a href={hrefOf()}>{t('admin.users.moved-action')}</a>
        </OutOfDateNotice>
      ) : null}
      {review.element}
      {mappers.length === 0 ? (
        <Text data-empty>{t('admin.providers.mappers.none')}</Text>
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
      {panel.more ? <Text>{t('admin.providers.mappers.more')}</Text> : null}
      <DefaultMappers mappers={mappers} />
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
              {t('admin.providers.mappers.full', {
                count: MAX_UPSTREAM_MAPPERS_PER_PROVIDER,
              })}
            </Text>
          ) : null}
        </div>
      ) : (
        <MapperForm
          key={editing.key}
          mapper={editing.mapper}
          fields={panel.fields}
          locked={locked}
          onReview={(name, definition) =>
            reviewDraft(editing.mapper, name, definition)
          }
          onCancel={() => setEditing(null)}
        />
      )}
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
          <p>{t('admin.providers.mappers.delete.effect')}</p>
        </ConfirmDialog>
      )}
    </section>
  );
}

/** One mapper of the list: its place in the order, what it reads and writes, and its actions. */
function MapperEntry({
  mapper,
  place,
  locked,
  onEdit,
  onRemove,
}: {
  readonly mapper: Mapper;
  readonly place: number;
  readonly locked: boolean;
  readonly onEdit: () => void;
  readonly onRemove: () => void;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const linesOf = useMapperLines();
  return (
    <li className="flex flex-col gap-2 py-3" data-mapper={mapper.id}>
      <Heading level={3} id={headingId} className="wrap-anywhere">
        {t('admin.mappers.entry', { count: place, mapper: mapper.name })}
      </Heading>
      <KeyValueList
        aria-labelledby={headingId}
        items={linesOf(mapper.name, definitionOf(mapper))
          // The heading names it.
          .filter((line) => line.path !== 'name')
          .map((line) => ({
            key: line.path,
            label: line.label,
            value: <span className="wrap-anywhere">{line.value}</span>,
            mono: line.path !== 'transform',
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

/** The default mappers, and which of them a mapper of the provider replaces. */
function DefaultMappers({ mappers }: { readonly mappers: readonly Mapper[] }) {
  const { t } = useTranslator();
  const written = new Set(mappers.map((mapper) => mapper.definition.attribute));
  return (
    <details className="text-sm" data-default-mappers>
      <summary className="text-primary-text cursor-pointer underline-offset-4 hover:underline">
        {t('admin.providers.mappers.defaults.summary')}
      </summary>
      <div className="flex flex-col gap-2 pt-2">
        <Text className="text-sm">
          {t('admin.providers.mappers.defaults.body')}
        </Text>
        <ul className="flex flex-col gap-1">
          {DEFAULT_UPSTREAM_CLAIM_MAPPERS.map(({ claim, attribute }) => (
            <li key={attribute}>
              {written.has(attribute)
                ? t('admin.providers.mappers.defaults.replaced', {
                    claim: formatClaimPath(claim),
                    attribute,
                  })
                : t('admin.providers.mappers.defaults.entry', {
                    claim: formatClaimPath(claim),
                    attribute,
                  })}
            </li>
          ))}
        </ul>
      </div>
    </details>
  );
}

/** The editor's fields. */
interface EditorState {
  readonly name: string;
  /** The claim path's names, the claim first. */
  readonly claim: readonly string[];
  readonly attribute: string;
  /** The transform, or `''` for none. */
  readonly transform: ClaimTransform | '';
}

type EditorErrors = Partial<Record<'name' | 'claim' | 'attribute', string>>;

/**
 * The editor of a mapper: its name; the claim path it reads, of one to four names; the field of
 * the realm's user profile schema it writes; and its transform. Review checks the mapper as the
 * admin API does, then opens its diff.
 */
function MapperForm({
  mapper,
  fields,
  locked,
  onReview,
  onCancel,
}: {
  readonly mapper: Mapper | null;
  /** The fields of the realm's user profile schema; `null` when the console could not read them. */
  readonly fields: readonly string[] | null;
  readonly locked: boolean;
  /** Opens the review; answers `false` when the mapper would not change. */
  readonly onReview: (name: string, definition: UpstreamClaimMapper) => boolean;
  readonly onCancel: () => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const transformName = useTransformName();
  const [state, setState] = useState<EditorState>(() =>
    mapper === null
      ? { name: '', claim: [''], attribute: '', transform: '' }
      : {
          name: mapper.name,
          claim: mapper.definition.claim,
          attribute: mapper.definition.attribute,
          transform: mapper.definition.transform ?? '',
        }
  );
  const [errors, setErrors] = useState<EditorErrors>({});
  const [unchanged, setUnchanged] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const set = (change: Partial<EditorState>) =>
    setState((current) => ({ ...current, ...change }));

  // The editor takes the focus when it opens, so a keyboard reaches its first field.
  useEffect(() => {
    formRef.current?.focus();
  }, []);

  const problemText = (problem: UpstreamClaimMapperProblem): string => {
    switch (problem.code) {
      case 'invalid_claim':
        return t('admin.mappers.problem.claim', {
          count: MAX_CLAIM_NAME_LENGTH,
        });
      case 'invalid_attribute':
        return t('admin.mappers.problem.attribute');
      case 'reserved_attribute':
        return t('admin.providers.mappers.problem.reserved-attribute');
      case 'unknown_attribute':
        return t('admin.providers.mappers.problem.unknown-attribute');
      default:
        return t('admin.mappers.problem.other');
    }
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (locked) return;
    const name = state.name.trim();
    const found: EditorErrors = {};
    if (
      name === '' ||
      name.length > NAME_MAX_LENGTH ||
      LINE_BREAKING.test(name)
    ) {
      found.name = t('admin.mappers.problem.name', { count: NAME_MAX_LENGTH });
    }
    const check = checkUpstreamClaimMapper(
      {
        claim: state.claim.map((part) => part.trim()),
        attribute: state.attribute.trim(),
        ...(state.transform === '' ? {} : { transform: state.transform }),
      },
      fields === null ? {} : { profileFields: new Set(fields) }
    );
    if (!check.ok) {
      for (const problem of check.problems) {
        const field = problem.path[0] === 'claim' ? 'claim' : 'attribute';
        found[field] ??= problemText(problem);
      }
    }
    setErrors(found);
    if (Object.keys(found).length > 0 || !check.ok) return;
    setUnchanged(!onReview(name, check.mapper));
  };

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
        help={t('admin.providers.mappers.name-help')}
        error={errors.name}
      />
      <fieldset
        className="flex min-w-0 flex-col gap-3"
        aria-describedby={`${id}-claim-help`}
      >
        <legend className="text-foreground mb-1 font-semibold">
          {t('admin.providers.mappers.field.claim')}
        </legend>
        <p id={`${id}-claim-help`} className="text-muted-foreground text-sm">
          {errors.claim === undefined ? (
            t('admin.providers.mappers.claim-help', {
              count: MAX_CLAIM_PATH_DEPTH,
            })
          ) : (
            <span className="text-destructive">{errors.claim}</span>
          )}
        </p>
        {state.claim.map((name, index) => (
          <div key={index} className="flex flex-wrap items-end gap-2">
            <TextField
              id={`${id}-claim-${index}`}
              label={
                index === 0
                  ? t('admin.mappers.claim.name')
                  : t('admin.mappers.claim.member', { count: index + 1 })
              }
              value={name}
              onChange={(value) =>
                set({
                  claim: state.claim.map((entry, at) =>
                    at === index ? value : entry
                  ),
                })
              }
              maxLength={MAX_CLAIM_NAME_LENGTH}
              invalid={errors.claim !== undefined}
              mono
            />
            {index === 0 ? null : (
              <Button
                type="button"
                variant="outline"
                onClick={() =>
                  set({ claim: state.claim.filter((_, at) => at !== index) })
                }
                aria-label={t('admin.mappers.claim.remove-label', {
                  count: index + 1,
                })}
              >
                {t('admin.mappers.claim.remove')}
              </Button>
            )}
          </div>
        ))}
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
      </fieldset>
      {fields !== null &&
      fields.length > 0 &&
      (state.attribute === '' || fields.includes(state.attribute)) ? (
        <NativeSelect
          label={t('admin.mappers.field.attribute')}
          value={state.attribute}
          onChange={(attribute) => set({ attribute })}
          options={[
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
          description={t('admin.providers.mappers.attribute-help')}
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
            fields !== null && fields.length === 0
              ? t('admin.providers.mappers.attribute-none')
              : t('admin.providers.mappers.attribute-help')
          }
          error={errors.attribute}
          mono
        />
      )}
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
