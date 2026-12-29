import type { AdminSchemas } from '@qauth-labs/admin';
import { Button, Heading, Input, Label, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { useId, useState } from 'react';

import type { DescribedField } from './administration';
import { NativeCheckbox, NativeSelect } from './administration';

/**
 * WHAT THE ROLES AND GROUPS SCREENS SHARE (#683, ADR-020 §2 D): how a role is
 * named (a realm role, or a client role of its client), the addresses of the
 * role and group pages, and the forms of a role and of a group, each checked
 * as the admin API takes it, so a value it would refuse never reaches a
 * review.
 *
 * Roles and groups are flat: no role holds another, no group another group.
 */

/** A role's name, as the admin API takes it: a letter or digit, then letters, digits, `.`, `_`, `:` or `-`. */
const ROLE_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;
/** A group's name: such words, joined by single spaces. */
const GROUP_NAME_PATTERN =
  /^[A-Za-z0-9][A-Za-z0-9._:-]*(?: [A-Za-z0-9._:-]+)*$/;
/** An attribute's name: a letter, then up to 63 letters, digits, `.`, `_`, `:` or `-`. */
const ATTRIBUTE_NAME_PATTERN = /^[A-Za-z][A-Za-z0-9._:-]{0,63}$/;
/** The longest role or group name. */
export const NAME_MAX_LENGTH = 100;
/** The longest description. */
const DESCRIPTION_MAX_LENGTH = 500;
/** The most attributes a group holds. */
const ATTRIBUTES_MAX = 20;
/** The longest attribute value. */
const ATTRIBUTE_VALUE_MAX_LENGTH = 255;
/** The longest client_id. */
const CLIENT_ID_MAX_LENGTH = 255;
/** A character no description, attribute value or client_id the console sends holds. */
// oxlint-disable-next-line no-control-regex -- the control characters are what it refuses
const UNSHOWABLE = /[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁠-⁩﻿]/;

/** The page of one role. */
export const rolePath = (roleId: string) =>
  `/roles/${encodeURIComponent(roleId)}`;

/** The page of one group. */
export const groupPath = (groupId: string) =>
  `/groups/${encodeURIComponent(groupId)}`;

/** A role as a screen names it among others: its name, and its client for a client role. */
export function useRoleLabel(): (
  role: Pick<AdminSchemas.AdminRealmRoleReference, 'name' | 'client_id'>
) => string {
  const { t } = useTranslator();
  return (role) =>
    role.client_id === null
      ? role.name
      : t('admin.realm-roles.client-role-label', {
          role: role.name,
          client: role.client_id,
        });
}

/** What kind of role it is: a realm role, or a client role of its client. */
export function useRoleKind(): (
  role: Pick<AdminSchemas.AdminRealmRoleReference, 'client_id'>
) => string {
  const { t } = useTranslator();
  return (role) =>
    role.client_id === null
      ? t('admin.realm-roles.kind.realm')
      : t('admin.realm-roles.kind.client', { client: role.client_id });
}

/** Realm roles first, then client roles by client_id, each by name: the admin API's order. */
export function byRoleOrder(
  a: Pick<AdminSchemas.AdminRealmRoleReference, 'name' | 'client_id'>,
  b: Pick<AdminSchemas.AdminRealmRoleReference, 'name' | 'client_id'>
): number {
  const kindA = a.client_id === null ? '' : `~${a.client_id}`;
  const kindB = b.client_id === null ? '' : `~${b.client_id}`;
  if (kindA !== kindB) return kindA < kindB ? -1 : 1;
  return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
}

/** Whether `text` is one line the admin API shows as it is: no control or invisible character. */
const showable = (text: string) => !UNSHOWABLE.test(text);

/** A role as its form holds it. */
export interface RoleDraft {
  readonly name: string;
  readonly description: string;
  /** The client_id of a client role's client; `''` for a realm role. */
  readonly clientId: string;
}

/**
 * The form of a role: its name and description, and, for a new role, whether
 * it is a realm role or a client role and of which client. A client role's
 * client never changes, so an edit does not ask for it.
 */
export function RoleForm({
  heading,
  initial,
  creating,
  locked,
  onReview,
  onCancel,
}: {
  readonly heading: string;
  readonly initial: RoleDraft;
  /** Whether it creates the role: only then it asks for its kind and client. */
  readonly creating: boolean;
  readonly locked: boolean;
  /** Opens the review of `draft`; answers `false` when it changes nothing, which the form then says. */
  readonly onReview: (draft: RoleDraft) => boolean;
  readonly onCancel?: () => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [name, setName] = useState(initial.name);
  const [description, setDescription] = useState(initial.description);
  const [kind, setKind] = useState<'realm' | 'client'>(
    initial.clientId === '' ? 'realm' : 'client'
  );
  const [clientId, setClientId] = useState(initial.clientId);
  const [errors, setErrors] = useState<{
    readonly name?: string;
    readonly description?: string;
    readonly clientId?: string;
  }>({});
  // The last Review changed nothing: the form says so, until the next one.
  const [unchanged, setUnchanged] = useState(false);
  const submit = (event: { preventDefault(): void }) => {
    event.preventDefault();
    if (locked) return;
    const typed = {
      name: name.trim(),
      description: description.trim(),
      // A new realm role names no client, even after a client role's draft came back to the form.
      clientId: creating
        ? kind === 'client'
          ? clientId.trim()
          : ''
        : initial.clientId,
    };
    const found = {
      name:
        ROLE_NAME_PATTERN.test(typed.name) &&
        typed.name.length <= NAME_MAX_LENGTH
          ? undefined
          : t('admin.realm-roles.name-invalid'),
      description:
        typed.description.length <= DESCRIPTION_MAX_LENGTH &&
        showable(typed.description)
          ? undefined
          : t('admin.realm-roles.description-invalid'),
      clientId:
        !creating ||
        kind === 'realm' ||
        (typed.clientId !== '' &&
          typed.clientId.length <= CLIENT_ID_MAX_LENGTH &&
          showable(typed.clientId))
          ? undefined
          : t('admin.realm-roles.client-invalid'),
    };
    setErrors(found);
    if (Object.values(found).some((error) => error !== undefined)) return;
    setUnchanged(!onReview(typed));
  };
  return (
    <form
      className="rounded-surface border-border flex flex-col gap-4 border p-4"
      onSubmit={submit}
      noValidate
      aria-labelledby={`${id}-heading`}
    >
      <Heading level={2} id={`${id}-heading`}>
        {heading}
      </Heading>
      <Field
        id={`${id}-name`}
        label={t('admin.realm-roles.field.name')}
        value={name}
        onChange={setName}
        maxLength={NAME_MAX_LENGTH}
        help={t('admin.realm-roles.name-help')}
        error={errors.name}
        mono
      />
      <Field
        id={`${id}-description`}
        label={t('admin.realm-roles.field.description')}
        value={description}
        onChange={setDescription}
        maxLength={DESCRIPTION_MAX_LENGTH}
        help={t('admin.realm-roles.description-help')}
        error={errors.description}
      />
      {creating ? (
        <>
          <NativeSelect
            label={t('admin.realm-roles.field.kind')}
            value={kind}
            onChange={(value) =>
              setKind(value === 'client' ? 'client' : 'realm')
            }
            options={[
              { value: 'realm', label: t('admin.realm-roles.kind.realm') },
              {
                value: 'client',
                label: t('admin.realm-roles.kind.client-option'),
              },
            ]}
            description={t('admin.realm-roles.kind-help')}
          />
          {kind === 'client' ? (
            <Field
              id={`${id}-client`}
              label={t('admin.realm-roles.field.client')}
              value={clientId}
              onChange={setClientId}
              maxLength={CLIENT_ID_MAX_LENGTH}
              help={t('admin.realm-roles.client-help')}
              error={errors.clientId}
              mono
            />
          ) : null}
        </>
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
        {onCancel === undefined ? null : (
          <Button type="button" variant="outline" onClick={onCancel}>
            {t('admin.administration.cancel')}
          </Button>
        )}
      </div>
    </form>
  );
}

/** One text field of a form, with its help and its error. */
function Field({
  id,
  label,
  value,
  onChange,
  maxLength,
  help,
  error,
  mono = false,
}: {
  readonly id: string;
  readonly label: string;
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly maxLength: number;
  readonly help?: string;
  readonly error?: string;
  readonly mono?: boolean;
}) {
  const described = [
    error === undefined ? null : `${id}-error`,
    help === undefined ? null : `${id}-help`,
  ]
    .filter((entry): entry is string => entry !== null)
    .join(' ');
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        value={value}
        maxLength={maxLength}
        autoComplete="off"
        spellCheck={false}
        onChange={(event) => onChange(event.target.value)}
        aria-describedby={described === '' ? undefined : described}
        aria-invalid={error === undefined ? undefined : true}
        className={mono ? 'font-mono sm:max-w-96' : 'sm:max-w-96'}
      />
      {error === undefined ? null : (
        <p id={`${id}-error`} className="text-destructive text-sm">
          {error}
        </p>
      )}
      {help === undefined ? null : (
        <p id={`${id}-help`} className="text-muted-foreground text-sm">
          {help}
        </p>
      )}
    </div>
  );
}

/** A group's settings, as its form holds them. */
export interface GroupDraft {
  readonly name: string;
  readonly description: string;
  readonly isDefault: boolean;
  readonly attributes: readonly {
    readonly name: string;
    readonly value: string;
  }[];
}

/** A group's settings as its form starts from them. */
export function groupDraftOf(
  group: AdminSchemas.AdminGroup | null
): GroupDraft {
  if (group === null)
    return { name: '', description: '', isDefault: false, attributes: [] };
  return {
    name: group.name,
    description: group.description ?? '',
    isDefault: group.default,
    attributes: Object.entries(group.attributes)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([name, value]) => ({ name, value })),
  };
}

/**
 * The form of a group's settings: its name, description, attributes (each a
 * name and one string, at most 20) and whether it is a default group, which
 * every account created in the realm from then on joins.
 */
export function GroupForm({
  heading,
  initial,
  locked,
  onReview,
  onCancel,
}: {
  readonly heading: string;
  readonly initial: GroupDraft;
  readonly locked: boolean;
  /** Opens the review of `draft`; answers `false` when it changes nothing, which the form then says. */
  readonly onReview: (draft: GroupDraft) => boolean;
  readonly onCancel?: () => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [name, setName] = useState(initial.name);
  const [description, setDescription] = useState(initial.description);
  const [isDefault, setDefault] = useState(initial.isDefault);
  const [rows, setRows] = useState(initial.attributes);
  const [errors, setErrors] = useState<{
    readonly name?: string;
    readonly description?: string;
    readonly attributes?: string;
  }>({});
  // The last Review changed nothing: the form says so, until the next one.
  const [unchanged, setUnchanged] = useState(false);
  const setRow = (
    index: number,
    row: { readonly name: string; readonly value: string }
  ) =>
    setRows((current) =>
      current.map((entry, at) => (at === index ? row : entry))
    );
  const submit = (event: { preventDefault(): void }) => {
    event.preventDefault();
    if (locked) return;
    const typedName = name.trim();
    const typedDescription = description.trim();
    // A value is kept as typed: the admin API stores the spaces at either end, so trimming one would
    // change an attribute the admin did not touch.
    const attributes = rows
      .map((row) => ({ name: row.name.trim(), value: row.value }))
      .filter((row) => row.name !== '' || row.value.trim() !== '');
    const names = new Set(attributes.map((row) => row.name));
    const found = {
      name:
        GROUP_NAME_PATTERN.test(typedName) &&
        typedName.length <= NAME_MAX_LENGTH
          ? undefined
          : t('admin.groups.name-invalid'),
      description:
        typedDescription.length <= DESCRIPTION_MAX_LENGTH &&
        showable(typedDescription)
          ? undefined
          : t('admin.realm-roles.description-invalid'),
      attributes:
        attributes.length <= ATTRIBUTES_MAX &&
        names.size === attributes.length &&
        attributes.every(
          (row) =>
            ATTRIBUTE_NAME_PATTERN.test(row.name) &&
            row.value.length <= ATTRIBUTE_VALUE_MAX_LENGTH &&
            showable(row.value)
        )
          ? undefined
          : t('admin.groups.attributes-invalid', { count: ATTRIBUTES_MAX }),
    };
    setErrors(found);
    if (Object.values(found).some((error) => error !== undefined)) return;
    setUnchanged(
      !onReview({
        name: typedName,
        description: typedDescription,
        isDefault,
        attributes,
      })
    );
  };
  return (
    <form
      className="rounded-surface border-border flex flex-col gap-4 border p-4"
      onSubmit={submit}
      noValidate
      aria-labelledby={`${id}-heading`}
    >
      <Heading level={2} id={`${id}-heading`}>
        {heading}
      </Heading>
      <Field
        id={`${id}-name`}
        label={t('admin.groups.field.name')}
        value={name}
        onChange={setName}
        maxLength={NAME_MAX_LENGTH}
        help={t('admin.groups.name-help')}
        error={errors.name}
      />
      <Field
        id={`${id}-description`}
        label={t('admin.groups.field.description')}
        value={description}
        onChange={setDescription}
        maxLength={DESCRIPTION_MAX_LENGTH}
        error={errors.description}
      />
      <NativeCheckbox
        checked={isDefault}
        onChange={setDefault}
        description={t('admin.groups.default-help')}
      >
        {t('admin.groups.field.default')}
      </NativeCheckbox>
      <fieldset
        className="flex flex-col gap-3"
        aria-describedby={`${id}-attributes-help`}
      >
        <legend className="text-foreground mb-1 font-semibold">
          {t('admin.groups.field.attributes')}
        </legend>
        <p
          id={`${id}-attributes-help`}
          className="text-muted-foreground text-sm"
        >
          {errors.attributes === undefined ? (
            t('admin.groups.attributes-help', { count: ATTRIBUTES_MAX })
          ) : (
            <span className="text-destructive">{errors.attributes}</span>
          )}
        </p>
        {rows.length === 0 ? (
          <Text>{t('admin.groups.attributes.none')}</Text>
        ) : null}
        {rows.map((row, index) => (
          <div
            key={index}
            className="flex flex-wrap items-end gap-2"
            data-attribute-row={index}
          >
            <div className="flex min-w-0 flex-col gap-1.5">
              <Label htmlFor={`${id}-attribute-${index}-name`}>
                {t('admin.groups.attribute.name', { count: index + 1 })}
              </Label>
              <Input
                id={`${id}-attribute-${index}-name`}
                value={row.name}
                maxLength={64}
                autoComplete="off"
                spellCheck={false}
                onChange={(event) =>
                  setRow(index, { ...row, name: event.target.value })
                }
                className="max-w-56 font-mono"
              />
            </div>
            <div className="flex min-w-0 flex-col gap-1.5">
              <Label htmlFor={`${id}-attribute-${index}-value`}>
                {t('admin.groups.attribute.value', { count: index + 1 })}
              </Label>
              <Input
                id={`${id}-attribute-${index}-value`}
                value={row.value}
                maxLength={ATTRIBUTE_VALUE_MAX_LENGTH}
                autoComplete="off"
                spellCheck={false}
                onChange={(event) =>
                  setRow(index, { ...row, value: event.target.value })
                }
                className="max-w-72"
              />
            </div>
            <Button
              type="button"
              variant="outline"
              onClick={() =>
                setRows((current) => current.filter((_, at) => at !== index))
              }
              aria-label={t('admin.groups.attribute.remove-label', {
                count: index + 1,
              })}
            >
              {t('admin.groups.attribute.remove')}
            </Button>
          </div>
        ))}
        <div>
          <Button
            type="button"
            variant="outline"
            disabled={rows.length >= ATTRIBUTES_MAX}
            onClick={() =>
              setRows((current) => [...current, { name: '', value: '' }])
            }
          >
            {t('admin.groups.attribute.add')}
          </Button>
        </div>
      </fieldset>
      {unchanged ? (
        <p role="status" className="text-muted-foreground text-sm">
          {t('admin.realm-roles.unchanged')}
        </p>
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={locked}>
          {t('admin.administration.review')}
        </Button>
        {onCancel === undefined ? null : (
          <Button type="button" variant="outline" onClick={onCancel}>
            {t('admin.administration.cancel')}
          </Button>
        )}
      </div>
    </form>
  );
}

/** A group's attributes as one object, as the admin API takes them. */
export function attributesOf(draft: GroupDraft): Record<string, string> {
  return Object.fromEntries(
    draft.attributes.map((row) => [row.name, row.value])
  );
}

/**
 * The fields a group's settings change, before and after, for its diff: the
 * name, the description, the default flag and each attribute added, changed
 * or removed. Making a group a default group gives every new account what it
 * carries: it loosens; the rest is neutral.
 */
export function useGroupFields(): (
  before: GroupDraft | null,
  after: GroupDraft
) => DescribedField[] {
  const { t } = useTranslator();
  return (before, after) => {
    const fields: DescribedField[] = [];
    if (before?.name !== after.name) {
      fields.push({
        path: 'name',
        label: t('admin.groups.field.name'),
        before: before?.name ?? null,
        after: after.name,
        direction: 'neutral',
      });
    }
    const descriptionBefore =
      before === null || before.description === '' ? null : before.description;
    const descriptionAfter =
      after.description === '' ? null : after.description;
    if (
      descriptionBefore !== descriptionAfter &&
      !(before === null && descriptionAfter === null)
    ) {
      fields.push({
        path: 'description',
        label: t('admin.groups.field.description'),
        before: descriptionBefore,
        after: descriptionAfter,
        direction: 'neutral',
      });
    }
    if (
      (before?.isDefault ?? false) !== after.isDefault ||
      (before === null && after.isDefault)
    ) {
      fields.push({
        path: 'default',
        label: t('admin.groups.field.default'),
        before: before === null ? null : before.isDefault,
        after: after.isDefault,
        direction: after.isDefault ? 'loosening' : 'tightening',
      });
    }
    const was = new Map(
      (before?.attributes ?? []).map((row) => [row.name, row.value])
    );
    const now = new Map(after.attributes.map((row) => [row.name, row.value]));
    const names = [...new Set([...was.keys(), ...now.keys()])].sort();
    for (const name of names) {
      if (was.get(name) === now.get(name)) continue;
      fields.push({
        path: `attributes.${name}`,
        label: t('admin.groups.attribute.field', { attribute: name }),
        before: was.get(name) ?? null,
        after: now.get(name) ?? null,
        direction: 'neutral',
      });
    }
    return fields;
  };
}

/**
 * A choice of one item and its review: a native select with its label and
 * help, and a Review button. It picks a role to assign or a group to join.
 */
export function PickForm({
  label,
  help,
  options,
  locked,
  onReview,
}: {
  readonly label: string;
  readonly help?: string;
  readonly options: readonly {
    readonly value: string;
    readonly label: string;
  }[];
  readonly locked: boolean;
  readonly onReview: (value: string) => void;
}) {
  const { t } = useTranslator();
  const [value, setValue] = useState(options[0]?.value ?? '');
  // An option the page no longer offers (it changed since) is no choice.
  const chosen = options.some((option) => option.value === value)
    ? value
    : (options[0]?.value ?? '');
  return (
    <form
      className="flex flex-col gap-3"
      onSubmit={(event) => {
        event.preventDefault();
        if (!locked && chosen !== '') onReview(chosen);
      }}
    >
      <NativeSelect
        label={label}
        options={options}
        value={chosen}
        onChange={setValue}
        description={help}
      />
      <div>
        <Button type="submit" disabled={locked || chosen === ''}>
          {t('admin.administration.review')}
        </Button>
      </div>
    </form>
  );
}
