import {
  PROFILE_EDITORS,
  PROFILE_FIELD_TYPES,
  PROFILE_HELP_MAX_LENGTH,
  PROFILE_LABEL_MAX_LENGTH,
  PROFILE_MAX_FIELDS,
  PROFILE_VALUE_MAX_LENGTH,
  type ProfileEditor,
  type ProfileField,
  type ProfileFieldType,
  type ProfileSchemaProblem,
  profileSchemaProblems,
  type ProfileValidator,
  profileValueProblem,
  type ProfileValueReason,
} from '@qauth-labs/shared-user-profile';
import { Button, type SettingControlProps } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { ConfirmDialog } from '@qauth-labs/ui/interactive';
import { useId, useState } from 'react';

import type { ConsoleView } from '../server/console-data';
import type { UserProfileView } from '../server/user-profile';
import {
  FIELD_CLASS,
  PolicyForm,
  SettingsSection,
  usePolicyEditor,
  valueAt,
} from './realm-policy';
import { RealmSettingRow } from './settings';

/**
 * THE USER PROFILE SCREEN (#697, ADR-020 fork E): the fields a realm's
 * accounts have beyond their identifiers (`userProfile.fields`), in the order
 * a form shows them. The admin adds a field or edits one (its label, help,
 * type, whether it is required, who edits it, and its validators), tries a
 * value against it before saving, orders the fields and removes one. The
 * screen holds the schema to the same rules as the admin API, with the same
 * function (`profileSchemaProblems` of `@qauth-labs/shared-user-profile`), and
 * the try-out runs the one check of a value the server runs
 * (`profileValueProblem`). A change saves through the policy update, after
 * the admin API's preview: every change is a write.
 *
 * A field's name is where its values are stored, so it is set once, when the
 * field is added. Removing a field some account holds a value of asks first;
 * no value is deleted: a field added again under the name shows them.
 */

/** The screen's data: the realm's policies, and which fields hold values. */
export type ShownUserProfile = Extract<
  UserProfileView,
  { readonly kind: 'shown' }
>;

const PATH = 'userProfile.fields';

/** The fields of a stored or drafted schema, as far as it is a list. */
export function fieldsOf(value: unknown): ProfileField[] {
  return Array.isArray(value) ? (value as ProfileField[]) : [];
}

/** A field as the form edits it: every member as typed. */
export interface FieldDraft {
  readonly name: string;
  readonly label: string;
  readonly help: string;
  readonly type: ProfileFieldType;
  readonly required: boolean;
  readonly editor: ProfileEditor;
  /** `text`: the length bounds, empty for none. */
  readonly minLength: string;
  readonly maxLength: string;
  /** `text`: a format the value must have. */
  readonly format: 'none' | 'email' | 'url';
  /** `date`: the earliest and latest dates, empty for none. */
  readonly earliest: string;
  readonly latest: string;
  /** `choice`: one option a line, `value: Label`. */
  readonly options: string;
}

/** A new field's form: a text field the person edits. */
export const EMPTY_DRAFT: FieldDraft = {
  name: '',
  label: '',
  help: '',
  type: 'text',
  required: false,
  editor: 'user',
  minLength: '',
  maxLength: '',
  format: 'none',
  earliest: '',
  latest: '',
  options: '',
};

/** A field's form, filled from the field. */
export function draftOf(field: ProfileField): FieldDraft {
  const draft = {
    ...EMPTY_DRAFT,
    name: field.name,
    label: field.label,
    help: field.help ?? '',
    type: field.type,
    required: field.required,
    editor: field.editor,
  };
  let format: FieldDraft['format'] = 'none';
  let minLength = '';
  let maxLength = '';
  let earliest = '';
  let latest = '';
  let options = '';
  for (const validator of field.validators) {
    switch (validator.kind) {
      case 'length':
        minLength = String(validator.min);
        maxLength = String(validator.max);
        break;
      case 'email':
      case 'url':
        format = validator.kind;
        break;
      case 'dateRange':
        earliest = validator.min ?? '';
        latest = validator.max ?? '';
        break;
      case 'options':
        options = validator.options
          .map((option) => `${option.value}: ${option.label}`)
          .join('\n');
        break;
    }
  }
  return { ...draft, format, minLength, maxLength, earliest, latest, options };
}

/** A number as typed: a whole number, or `NaN`, which the schema's rules refuse. */
const typedInteger = (text: string): number =>
  /^\d{1,6}$/.test(text.trim()) ? Number(text) : NaN;

/** The options a `choice` form lists, one a line: `value: Label`, or the value alone. */
function optionsOf(text: string): { value: string; label: string }[] {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '')
    .map((line) => {
      const colon = line.indexOf(':');
      if (colon === -1) return { value: line, label: line };
      return {
        value: line.slice(0, colon).trim(),
        label: line.slice(colon + 1).trim(),
      };
    });
}

/** The field a form describes. */
export function fieldOf(draft: FieldDraft): ProfileField {
  const validators: ProfileValidator[] = [];
  if (draft.type === 'text') {
    if (draft.minLength.trim() !== '' || draft.maxLength.trim() !== '') {
      validators.push({
        kind: 'length',
        min: draft.minLength.trim() === '' ? 0 : typedInteger(draft.minLength),
        max:
          draft.maxLength.trim() === ''
            ? PROFILE_VALUE_MAX_LENGTH
            : typedInteger(draft.maxLength),
      });
    }
    if (draft.format !== 'none') validators.push({ kind: draft.format });
  }
  if (draft.type === 'date' && (draft.earliest !== '' || draft.latest !== '')) {
    validators.push({
      kind: 'dateRange',
      min: draft.earliest === '' ? null : draft.earliest,
      max: draft.latest === '' ? null : draft.latest,
    });
  }
  if (draft.type === 'choice') {
    validators.push({ kind: 'options', options: optionsOf(draft.options) });
  }
  return {
    name: draft.name.trim(),
    label: draft.label.trim(),
    help: draft.help.trim() === '' ? null : draft.help.trim(),
    type: draft.type,
    required: draft.required,
    editor: draft.editor,
    validators,
  };
}

/** A problem of the schema as the screen says it. Each key is written out, so the catalog check reads it. */
export function problemText(
  t: Translator['t'],
  problem: ProfileSchemaProblem
): string {
  switch (problem.code) {
    case 'too_many_fields':
      return t('admin.user-profile.problem.too-many', {
        max: PROFILE_MAX_FIELDS,
      });
    case 'invalid_name':
      return t('admin.user-profile.problem.name');
    case 'reserved_name':
      return t('admin.user-profile.problem.reserved');
    case 'duplicate_name':
      return t('admin.user-profile.problem.duplicate');
    case 'invalid_label':
      return t('admin.user-profile.problem.label', {
        max: PROFILE_LABEL_MAX_LENGTH,
      });
    case 'invalid_help':
      return t('admin.user-profile.problem.help', {
        max: PROFILE_HELP_MAX_LENGTH,
      });
    case 'invalid_length':
      return t('admin.user-profile.problem.length', {
        max: PROFILE_VALUE_MAX_LENGTH,
      });
    case 'invalid_date_range':
      return t('admin.user-profile.problem.date-range');
    case 'options_missing':
      return t('admin.user-profile.problem.options-missing');
    case 'invalid_options':
      return t('admin.user-profile.problem.options');
    case 'duplicate_option':
      return t('admin.user-profile.problem.duplicate-option');
    // The form builds none of these: a schema stored otherwise is refused as a whole.
    case 'not_a_list':
    case 'not_a_field':
    case 'unknown_member':
    case 'invalid_type':
    case 'invalid_required':
    case 'invalid_editor':
    case 'not_a_validator':
    case 'unknown_validator':
    case 'validator_not_for_type':
    case 'validator_repeated':
    case 'formats_conflict':
      return t('admin.user-profile.problem.shape');
  }
}

/** Why a value is refused, as the account page and the try-out say it. */
export function valueProblemText(
  t: Translator['t'],
  reason: ProfileValueReason
): string {
  switch (reason) {
    case 'required':
      return t('admin.user-profile.value.required');
    case 'too_short':
      return t('admin.user-profile.value.too-short');
    case 'too_long':
      return t('admin.user-profile.value.too-long');
    case 'not_allowed':
      return t('admin.user-profile.value.not-allowed');
    case 'invalid_format':
    case 'unknown':
    case 'read_only':
      return t('admin.user-profile.value.invalid-format');
  }
}

/** A field type's name. */
export function typeName(t: Translator['t'], type: ProfileFieldType): string {
  switch (type) {
    case 'text':
      return t('admin.user-profile.type.text');
    case 'date':
      return t('admin.user-profile.type.date');
    case 'choice':
      return t('admin.user-profile.type.choice');
  }
}

/** Who edits a field, as the screen says it. */
export function editorName(t: Translator['t'], editor: ProfileEditor): string {
  switch (editor) {
    case 'user':
      return t('admin.user-profile.editor.user');
    case 'admin':
      return t('admin.user-profile.editor.admin');
  }
}

/** The user profile screen. */
export function UserProfileScreen({
  data,
  view,
}: {
  readonly data: ShownUserProfile;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const labels = { [PATH]: t('admin.user-profile.fields') };
  // The field form open on the list: while it is, the list and Review wait for it.
  const [editing, setEditing] = useState<Editing | null>(null);
  const editor = usePolicyEditor({
    csrf: view.csrf,
    realmId: data.realm.id,
    policies: data.policies,
    labels,
    checks: {
      [PATH]: (value) =>
        profileSchemaProblems(value).length === 0
          ? undefined
          : t('admin.user-profile.invalid'),
    },
  });
  return (
    <PolicyForm
      editor={editor}
      csrf={view.csrf}
      reviewHeading={t('admin.realm-settings.review-heading')}
      savedText={t('admin.realm-settings.saved')}
      blocked={editing !== null}
      onReset={() => setEditing(null)}
    >
      <SettingsSection
        heading={t('admin.user-profile.section')}
        body={t('admin.user-profile.section-body')}
      >
        <RealmSettingRow
          path="userProfile.fields"
          label={labels[PATH] as string}
          value={editor.saved(PATH)}
          error={editor.errorOf(PATH)}
          control={(field) => (
            <ProfileFieldsControl
              field={field}
              legend={labels[PATH] as string}
              value={fieldsOf(editor.value(PATH))}
              savedNames={fieldsOf(editor.saved(PATH)).map(
                (saved) => saved.name
              )}
              checkedNames={fieldsOf(valueAt(data.policies, PATH)).map(
                (loaded) => loaded.name
              )}
              stored={data.stored}
              editing={editing}
              onEditing={setEditing}
              onChange={(fields) => editor.set(PATH, fields)}
            />
          )}
        />
      </SettingsSection>
    </PolicyForm>
  );
}

/** The form open on the screen: a new field, or the field at `index`. */
type Editing = { readonly index: number | null; readonly draft: FieldDraft };

/**
 * The fields, in their order, each with its type, whether it is required and who edits it, and
 * buttons to edit, move and remove it; and the form of the field being added or edited.
 */
function ProfileFieldsControl({
  field,
  legend,
  value,
  savedNames,
  checkedNames,
  stored,
  editing,
  onEditing: setEditing,
  onChange,
}: {
  readonly field: SettingControlProps;
  readonly legend: string;
  readonly value: readonly ProfileField[];
  /** The names of the stored schema's fields: a field not yet saved holds no value. */
  readonly savedNames: readonly string[];
  /** The fields the loader asked about: those of the schema as the page loaded it. */
  readonly checkedNames: readonly string[];
  /** Which of those hold values, or `null` when the console could not tell. */
  readonly stored: readonly string[] | null;
  /** The field form open on the list, or `null`. */
  readonly editing: Editing | null;
  readonly onEditing: (editing: Editing | null) => void;
  readonly onChange: (fields: ProfileField[]) => void;
}) {
  const { t } = useTranslator();
  const [removing, setRemoving] = useState<string | null>(null);

  const move = (index: number, by: -1 | 1) => {
    const next = [...value];
    const [moved] = next.splice(index, 1);
    if (moved === undefined) return;
    next.splice(index + by, 0, moved);
    onChange(next);
  };
  const remove = (name: string) => {
    onChange(value.filter((candidate) => candidate.name !== name));
    setRemoving(null);
  };
  /**
   * Whether the console knows no account holds a value of the field: the loader asked about it
   * and found none. A field saved since the page loaded, such as one added again under the name of
   * a field removed earlier, was never asked about.
   */
  const knownEmpty = (name: string) =>
    stored !== null && checkedNames.includes(name) && !stored.includes(name);
  /** Whether removing the field asks first: a saved field some account may hold a value of. */
  const asks = (name: string) => savedNames.includes(name) && !knownEmpty(name);
  // While a field form is open, the list waits: its index names the field it edits.
  const listBusy = editing !== null;

  return (
    <fieldset
      id={field.id}
      aria-describedby={field['aria-describedby']}
      className="m-0 flex min-w-0 flex-col gap-4 border-0 p-0"
    >
      <legend className="sr-only">{legend}</legend>
      {value.length === 0 ? (
        <p className="text-muted-foreground text-sm">
          {t('admin.user-profile.none')}
        </p>
      ) : (
        <ol className="flex flex-col gap-3">
          {value.map((profileField, index) => (
            <li
              key={profileField.name}
              data-profile-field={profileField.name}
              {...(stored?.includes(profileField.name)
                ? { 'data-has-values': '' }
                : {})}
              className="border-border flex flex-col gap-1.5 border-s-2 ps-3"
            >
              <p className="text-foreground text-sm font-medium">
                {profileField.label}{' '}
                <code className="font-mono">{profileField.name}</code>
              </p>
              <p className="text-muted-foreground text-sm">
                {t('admin.user-profile.field-summary', {
                  type: typeName(t, profileField.type),
                  requirement: profileField.required
                    ? t('admin.user-profile.required')
                    : t('admin.user-profile.optional'),
                  editor: editorName(t, profileField.editor),
                })}
              </p>
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={listBusy}
                  aria-label={t('admin.user-profile.edit-label', {
                    field: profileField.label,
                  })}
                  onClick={() =>
                    setEditing({ index, draft: draftOf(profileField) })
                  }
                >
                  {t('admin.user-profile.edit')}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={listBusy || index === 0}
                  aria-label={t('admin.user-profile.move-up-label', {
                    field: profileField.label,
                  })}
                  onClick={() => move(index, -1)}
                >
                  {t('admin.user-profile.move-up')}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={listBusy || index === value.length - 1}
                  aria-label={t('admin.user-profile.move-down-label', {
                    field: profileField.label,
                  })}
                  onClick={() => move(index, 1)}
                >
                  {t('admin.user-profile.move-down')}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={listBusy}
                  aria-label={t('admin.user-profile.remove-label', {
                    field: profileField.label,
                  })}
                  onClick={() =>
                    asks(profileField.name)
                      ? setRemoving(profileField.name)
                      : remove(profileField.name)
                  }
                >
                  {t('admin.user-profile.remove')}
                </Button>
              </div>
            </li>
          ))}
        </ol>
      )}
      {editing === null ? (
        <div>
          <Button
            type="button"
            variant="outline"
            disabled={value.length >= PROFILE_MAX_FIELDS}
            onClick={() => setEditing({ index: null, draft: EMPTY_DRAFT })}
          >
            {t('admin.user-profile.add')}
          </Button>
        </div>
      ) : (
        <FieldForm
          editing={editing}
          fields={value}
          onDraft={(draft) => setEditing({ ...editing, draft })}
          onCancel={() => setEditing(null)}
          onSave={(saved) => {
            const next = [...value];
            if (editing.index === null) next.push(saved);
            else next[editing.index] = saved;
            onChange(next);
            setEditing(null);
          }}
        />
      )}
      {removing === null ? null : (
        <ConfirmDialog
          title={t('admin.user-profile.confirm-remove.title', {
            field: removing,
          })}
          phrase={removing}
          confirmLabel={t('admin.user-profile.confirm-remove.confirm')}
          tone="default"
          onConfirm={() => remove(removing)}
          onCancel={() => setRemoving(null)}
        >
          <p>
            {stored?.includes(removing)
              ? t('admin.user-profile.confirm-remove.body-stored', {
                  field: removing,
                })
              : t('admin.user-profile.confirm-remove.body-unknown', {
                  field: removing,
                })}
          </p>
        </ConfirmDialog>
      )}
    </fieldset>
  );
}

/**
 * The form of a field being added or edited: its members, its validators by its type, the
 * problems the schema's rules find in it, and a value to try against it.
 */
function FieldForm({
  editing,
  fields,
  onDraft,
  onCancel,
  onSave,
}: {
  readonly editing: Editing;
  readonly fields: readonly ProfileField[];
  readonly onDraft: (draft: FieldDraft) => void;
  readonly onCancel: () => void;
  readonly onSave: (field: ProfileField) => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const { draft, index } = editing;
  const candidate = fieldOf(draft);
  // The schema as it would stand: the problems of this field alone are the form's.
  const position = index ?? fields.length;
  const schema = [...fields];
  schema[position] = candidate;
  const problems = profileSchemaProblems(schema).filter(
    (problem) =>
      problem.path[0] === position || problem.code === 'too_many_fields'
  );
  const set = (members: Partial<FieldDraft>) =>
    onDraft({ ...draft, ...members });
  const heading =
    index === null
      ? t('admin.user-profile.form.add-heading')
      : t('admin.user-profile.form.edit-heading', {
          field: draft.label || draft.name,
        });

  return (
    <section
      aria-labelledby={`${id}-heading`}
      className="border-border flex flex-col gap-3 rounded-md border p-4"
    >
      <h3
        id={`${id}-heading`}
        className="text-foreground text-base font-semibold"
      >
        {heading}
      </h3>
      {index === null ? (
        <TextField
          id={`${id}-name`}
          label={t('admin.user-profile.form.name')}
          help={t('admin.user-profile.form.name-help')}
          value={draft.name}
          maxLength={64}
          onChange={(name) => set({ name })}
        />
      ) : (
        <p className="text-muted-foreground text-sm">
          {t('admin.user-profile.form.name-fixed', { field: draft.name })}
        </p>
      )}
      <TextField
        id={`${id}-label`}
        label={t('admin.user-profile.form.label')}
        value={draft.label}
        maxLength={PROFILE_LABEL_MAX_LENGTH}
        onChange={(label) => set({ label })}
      />
      <TextField
        id={`${id}-help`}
        label={t('admin.user-profile.form.help')}
        value={draft.help}
        maxLength={PROFILE_HELP_MAX_LENGTH}
        onChange={(help) => set({ help })}
      />
      <SelectField
        id={`${id}-type`}
        label={t('admin.user-profile.form.type')}
        value={draft.type}
        options={PROFILE_FIELD_TYPES.map((type) => ({
          value: type,
          label: typeName(t, type),
        }))}
        onChange={(type) => set({ type: type as ProfileFieldType })}
      />
      <SelectField
        id={`${id}-editor`}
        label={t('admin.user-profile.form.editor')}
        value={draft.editor}
        options={PROFILE_EDITORS.map((editor) => ({
          value: editor,
          label: editorName(t, editor),
        }))}
        onChange={(editor) => set({ editor: editor as ProfileEditor })}
      />
      <div className="flex items-start gap-2">
        <input
          id={`${id}-required`}
          type="checkbox"
          checked={draft.required}
          onChange={(event) => set({ required: event.target.checked })}
          className="accent-primary mt-0.5 size-5 shrink-0"
        />
        <label htmlFor={`${id}-required`} className="text-foreground text-sm">
          {t('admin.user-profile.form.required')}
        </label>
      </div>
      {draft.type === 'text' ? (
        <>
          <TextField
            id={`${id}-min`}
            label={t('admin.user-profile.form.min-length')}
            value={draft.minLength}
            inputMode="numeric"
            maxLength={6}
            onChange={(minLength) => set({ minLength })}
          />
          <TextField
            id={`${id}-max`}
            label={t('admin.user-profile.form.max-length')}
            value={draft.maxLength}
            inputMode="numeric"
            maxLength={6}
            onChange={(maxLength) => set({ maxLength })}
          />
          <SelectField
            id={`${id}-format`}
            label={t('admin.user-profile.form.format')}
            value={draft.format}
            options={[
              {
                value: 'none',
                label: t('admin.user-profile.form.format-none'),
              },
              {
                value: 'email',
                label: t('admin.user-profile.form.format-email'),
              },
              { value: 'url', label: t('admin.user-profile.form.format-url') },
            ]}
            onChange={(format) =>
              set({ format: format as FieldDraft['format'] })
            }
          />
        </>
      ) : null}
      {draft.type === 'date' ? (
        <>
          <TextField
            id={`${id}-earliest`}
            label={t('admin.user-profile.form.earliest')}
            help={t('admin.user-profile.form.date-help')}
            value={draft.earliest}
            onChange={(earliest) => set({ earliest })}
          />
          <TextField
            id={`${id}-latest`}
            label={t('admin.user-profile.form.latest')}
            help={t('admin.user-profile.form.date-help')}
            value={draft.latest}
            onChange={(latest) => set({ latest })}
          />
        </>
      ) : null}
      {draft.type === 'choice' ? (
        <div className="flex flex-col gap-1.5">
          <label
            htmlFor={`${id}-options`}
            className="text-foreground text-sm font-medium"
          >
            {t('admin.user-profile.form.options')}
          </label>
          <p
            id={`${id}-options-help`}
            className="text-muted-foreground text-sm"
          >
            {t('admin.user-profile.form.options-help')}
          </p>
          <textarea
            id={`${id}-options`}
            rows={4}
            spellCheck={false}
            aria-describedby={`${id}-options-help`}
            value={draft.options}
            onChange={(event) => set({ options: event.target.value })}
            className={`${FIELD_CLASS} py-1.5`}
          />
        </div>
      ) : null}
      {problems.length === 0 ? null : (
        <ul
          className="text-destructive flex flex-col gap-1 text-sm"
          aria-live="polite"
        >
          {[...new Set(problems.map((problem) => problemText(t, problem)))].map(
            (text) => (
              <li key={text}>{text}</li>
            )
          )}
        </ul>
      )}
      <ValuePreview field={candidate} usable={problems.length === 0} />
      <div className="flex flex-wrap gap-2">
        <Button
          type="button"
          disabled={problems.length > 0}
          onClick={() => onSave(candidate)}
        >
          {index === null
            ? t('admin.user-profile.form.save-add')
            : t('admin.user-profile.form.save-edit')}
        </Button>
        <Button type="button" variant="outline" onClick={onCancel}>
          {t('admin.user-profile.form.cancel')}
        </Button>
      </div>
    </section>
  );
}

/**
 * A value to try against the field before it is saved: whether the server would take it, by the
 * one check it runs (`profileValueProblem`).
 */
function ValuePreview({
  field,
  usable,
}: {
  readonly field: ProfileField;
  readonly usable: boolean;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [sample, setSample] = useState('');
  const reason = profileValueProblem(field, sample === '' ? null : sample);
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="text-foreground text-sm font-medium">
        {t('admin.user-profile.preview.label')}
      </label>
      <input
        id={id}
        type="text"
        autoComplete="off"
        spellCheck={false}
        maxLength={PROFILE_VALUE_MAX_LENGTH * 2}
        value={sample}
        aria-describedby={`${id}-result`}
        onChange={(event) => setSample(event.target.value)}
        className={FIELD_CLASS}
      />
      <p
        id={`${id}-result`}
        className="text-muted-foreground text-sm"
        aria-live="polite"
      >
        {!usable
          ? t('admin.user-profile.preview.unusable')
          : reason === undefined
            ? sample === ''
              ? t('admin.user-profile.preview.empty-accepted')
              : t('admin.user-profile.preview.accepted')
            : t('admin.user-profile.preview.refused', {
                reason: valueProblemText(t, reason),
              })}
      </p>
    </div>
  );
}

/** A labelled native text field. */
function TextField({
  id,
  label,
  help,
  value,
  onChange,
  maxLength,
  inputMode,
}: {
  readonly id: string;
  readonly label: string;
  readonly help?: string;
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly maxLength?: number;
  readonly inputMode?: 'numeric';
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="text-foreground text-sm font-medium">
        {label}
      </label>
      {help === undefined ? null : (
        <p id={`${id}-help`} className="text-muted-foreground text-sm">
          {help}
        </p>
      )}
      <input
        id={id}
        type="text"
        autoComplete="off"
        spellCheck={false}
        {...(inputMode === undefined ? {} : { inputMode })}
        {...(maxLength === undefined ? {} : { maxLength })}
        {...(help === undefined ? {} : { 'aria-describedby': `${id}-help` })}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        className={FIELD_CLASS}
      />
    </div>
  );
}

/** A labelled native select. */
function SelectField({
  id,
  label,
  value,
  options,
  onChange,
}: {
  readonly id: string;
  readonly label: string;
  readonly value: string;
  readonly options: readonly {
    readonly value: string;
    readonly label: string;
  }[];
  readonly onChange: (value: string) => void;
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="text-foreground text-sm font-medium">
        {label}
      </label>
      <select
        id={id}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        className={FIELD_CLASS}
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </div>
  );
}
