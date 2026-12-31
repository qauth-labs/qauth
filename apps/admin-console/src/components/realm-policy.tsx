import { Alert, Button, type SettingControlProps } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { type ReactNode, useCallback, useId, useMemo, useState } from 'react';

import type { RealmPolicyDocument } from '../server/realm-settings';
import {
  ChangeOutcome,
  ChangeReview,
  type DoneResult,
  type ProposedChange,
} from './administration';
import { previewOperation } from './step-up';

/**
 * THE REALM SETTINGS SCREENS' EDITOR (#695, ADR-020 §5): a screen holds the
 * realm's policies as `realms.get` represents them, and a draft value for each
 * setting the admin edits. Review sends the admin API the JSON Merge Patch
 * (RFC 7396) of the settings that changed, for its preview: the diff, and
 * whether each change is a write or a security change, is the admin API's
 * word, never the screen's. Save then runs `realms.policies.update` through the
 * step-up function, naming the ETag the preview read: a write runs at once, a
 * security change only once the admin's passkey approved it.
 *
 * The controls are native elements, as the administration screens' are
 * (`NativeSelect`): React Aria's press handling adds a `<style>` element the
 * console's policy refuses.
 */

/** The operation a realm settings screen saves with. */
export const POLICY_UPDATE = 'realms.policies.update';

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The value at a setting's dotted path in a policy document, or `undefined`. */
export function valueAt(document: unknown, path: string): unknown {
  let node = document;
  for (const segment of path.split('.')) {
    if (!isPlainObject(node) || !Object.hasOwn(node, segment)) return undefined;
    node = node[segment];
  }
  return node;
}

/** `value` as JSON with each object's keys in order, so `{a, b}` and `{b, a}` compare equal. */
function canonical(value: unknown): string {
  return (
    JSON.stringify(value ?? null, (_key, member: unknown) =>
      isPlainObject(member)
        ? Object.fromEntries(
            Object.entries(member).sort(([a], [b]) =>
              a < b ? -1 : a > b ? 1 : 0
            )
          )
        : member
    ) ?? 'null'
  );
}

/** Whether two values of a setting are the same; `undefined` reads as `null`. */
export function samePolicyValue(a: unknown, b: unknown): boolean {
  return canonical(a) === canonical(b);
}

/**
 * The JSON Merge Patch (RFC 7396) that turns `before` into `after`, or `undefined` when they are
 * the same: an object member by member, a member `after` drops as `null`, anything else whole.
 */
export function mergePatchOf(before: unknown, after: unknown): unknown {
  if (samePolicyValue(before, after)) return undefined;
  if (!isPlainObject(before) || !isPlainObject(after))
    return after === undefined ? null : after;
  const patch: Record<string, unknown> = {};
  for (const name of Object.keys(before)) {
    if (!Object.hasOwn(after, name)) patch[name] = null;
  }
  for (const [name, value] of Object.entries(after)) {
    const member = mergePatchOf(before[name], value);
    if (member !== undefined) patch[name] = member;
  }
  return patch;
}

/** `patch` with `value` at the dotted `path`. */
function withMember(
  patch: Record<string, unknown>,
  path: string,
  value: unknown
): void {
  const segments = path.split('.');
  let node = patch;
  for (const segment of segments.slice(0, -1)) {
    if (!isPlainObject(node[segment])) node[segment] = {};
    node = node[segment] as Record<string, unknown>;
  }
  node[segments[segments.length - 1] as string] = value;
}

/** The members of `extra` added to `patch`, member by member: a copy. */
export function mergedPatch(
  patch: Readonly<Record<string, unknown>>,
  extra: Readonly<Record<string, unknown>>
): Record<string, unknown> {
  const result: Record<string, unknown> = structuredClone(patch) as Record<
    string,
    unknown
  >;
  for (const [name, value] of Object.entries(extra)) {
    result[name] =
      isPlainObject(result[name]) && isPlainObject(value)
        ? mergedPatch(result[name] as Record<string, unknown>, value)
        : structuredClone(value);
  }
  return result;
}

/**
 * The patch a screen's drafts make of the stored `policies`: for each setting whose draft
 * differs from its stored value, the merge patch of that value, at its path.
 */
export function patchOf(
  policies: RealmPolicyDocument,
  drafts: ReadonlyMap<string, unknown>
): Record<string, unknown> {
  const patch: Record<string, unknown> = {};
  for (const [path, draft] of drafts) {
    const member = mergePatchOf(valueAt(policies, path), draft);
    if (member !== undefined) withMember(patch, path, member);
  }
  return patch;
}

/** RFC 7396 JSON Merge Patch of `target` with `patch`: a copy. */
function applyPatch(target: unknown, patch: unknown): unknown {
  if (!isPlainObject(patch)) return structuredClone(patch);
  const result: Record<string, unknown> = isPlainObject(target)
    ? structuredClone(target)
    : {};
  for (const [name, value] of Object.entries(patch)) {
    if (value === null) delete result[name];
    else result[name] = applyPatch(result[name], value);
  }
  return result;
}

/** A check of a draft value: the problem with it, or `undefined` when it may be saved. */
export type PolicyCheck = (value: unknown) => string | undefined;

/** A whole number from `min` to `max`, or `null` when `nullable`. */
export function integerCheck(
  t: Translator['t'],
  min: number,
  max: number,
  nullable = false
): PolicyCheck {
  return (value) => {
    if (nullable && value === null) return undefined;
    if (
      typeof value === 'number' &&
      Number.isInteger(value) &&
      value >= min &&
      value <= max
    ) {
      return undefined;
    }
    return t('admin.realm-settings.integer', { min, max });
  };
}

/** An `https` URL with a host, or `null`. */
export function httpsLinkCheck(t: Translator['t']): PolicyCheck {
  return (value) => {
    if (value === null) return undefined;
    if (typeof value === 'string' && value.length <= 2048) {
      try {
        const url = new URL(value);
        if (
          url.protocol === 'https:' &&
          url.hostname !== '' &&
          url.username === ''
        ) {
          return undefined;
        }
      } catch {
        // Not a URL: refused below.
      }
    }
    return t('admin.realm-settings.https-link');
  };
}

/** An origin the realm's account console may be served at, as the policy schema takes it, or `null`. */
export function consoleOriginCheck(t: Translator['t']): PolicyCheck {
  return (value) => {
    if (value === null) return undefined;
    if (typeof value === 'string' && value.length <= 512) {
      try {
        const url = new URL(value);
        // An origin as the URL parser writes it: no path, not even a final slash.
        const local = ['localhost', '127.0.0.1', '[::1]'].includes(
          url.hostname
        );
        if (
          url.origin === value &&
          (url.protocol === 'https:' || (url.protocol === 'http:' && local))
        ) {
          return undefined;
        }
      } catch {
        // Not a URL: refused below.
      }
    }
    return t('admin.realm-settings.console-origin');
  };
}

/** Members of a policy patch that a screen adds to its drafts' patch. */
type PatchMembers = Readonly<Record<string, unknown>>;

/**
 * Makes what a screen adds to the drafts' patch before its review, such as a secret it seals first.
 * `null` when it could not: the screen has said why, with {@link PolicyEditor.fail}.
 */
export type PreparePatch = () => Promise<PatchMembers | null>;

export interface PolicyEditor {
  /** The stored policies, as the last read or save answered them. */
  readonly policies: RealmPolicyDocument;
  /** A setting's stored value. */
  saved(path: string): unknown;
  /** A setting's value on the screen: its draft, or its stored value. */
  value(path: string): unknown;
  /** Edit a setting. */
  set(path: string, value: unknown): void;
  /** The problem with a setting's draft, or `undefined`. */
  errorOf(path: string): string | undefined;
  /** The settings whose draft differs from the stored value. */
  readonly changed: readonly string[];
  /** Whether any changed setting's draft has a problem. */
  readonly invalid: boolean;
  /** A review is open or on its way: the screen's controls wait. */
  readonly busy: boolean;
  /** A review is on its way: what the screen prepares for it, then its preview. */
  readonly previewing: boolean;
  readonly previewError: string | null;
  readonly review: ProposedChange | null;
  /** The last save ran. */
  readonly outcome: boolean;
  /**
   * Ask the admin API for the preview of the drafts' patch, with the members `prepare` makes added.
   * The screen is `busy` from the call on, so the drafts sent are the ones it shows.
   */
  readonly startReview: (prepare?: PreparePatch) => Promise<void>;
  /** Close the review, back to editing. */
  readonly cancelReview: () => void;
  /** Forget every draft. */
  reset(): void;
  /** The save ran: take the stored policies it answered, and forget the drafts. */
  readonly done: (result: DoneResult) => void;
  /** Say why the preview could not be had. */
  fail(message: string): void;
}

export interface PolicyEditorOptions {
  readonly csrf: string;
  readonly realmId: string;
  readonly policies: RealmPolicyDocument;
  /** Each setting's name on the screen, by its path: the diff names each change by it. */
  readonly labels: Readonly<Record<string, string>>;
  /** Each setting's check, by its path. */
  readonly checks?: Readonly<Record<string, PolicyCheck>>;
  /** Called once a save ran. */
  readonly onSaved?: () => void;
}

/** The drafts, the preview and the save of one realm settings screen. */
export function usePolicyEditor({
  csrf,
  realmId,
  policies: loaded,
  labels,
  checks = {},
  onSaved,
}: PolicyEditorOptions): PolicyEditor {
  const { t } = useTranslator();
  const [policies, setPolicies] = useState<RealmPolicyDocument>(loaded);
  const [drafts, setDrafts] = useState<ReadonlyMap<string, unknown>>(
    () => new Map()
  );
  const [review, setReview] = useState<ProposedChange | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [outcome, setOutcome] = useState(false);

  const saved = useCallback(
    (path: string) => valueAt(policies, path),
    [policies]
  );
  const changed = useMemo(
    () =>
      [...drafts.keys()].filter(
        (path) => !samePolicyValue(drafts.get(path), saved(path))
      ),
    [drafts, saved]
  );
  const value = (path: string) =>
    drafts.has(path) ? drafts.get(path) : saved(path);
  const errorOf = (path: string) =>
    changed.includes(path) ? checks[path]?.(drafts.get(path)) : undefined;
  const invalid = changed.some((path) => errorOf(path) !== undefined);

  const requestPreview = async (extra: PatchMembers) => {
    const body = mergedPatch(
      patchOf(
        policies,
        new Map(changed.map((path) => [path, drafts.get(path)]))
      ),
      extra
    );
    if (Object.keys(body).length === 0) return;
    const request = { path: { realmId }, body };
    const answer = await previewOperation(
      { operation: POLICY_UPDATE, request },
      { csrf, returnTo: `${window.location.pathname}${window.location.search}` }
    );
    if (answer === undefined) {
      setPreviewError(t('admin.step-up.lost'));
      return;
    }
    if (answer.kind === 'signedOut') {
      setPreviewError(t('admin.step-up.signed-out'));
      return;
    }
    if (answer.kind === 'signInAgain') {
      window.location.assign(answer.url);
      return;
    }
    if (answer.kind === 'refused') {
      setPreviewError(t('admin.step-up.refused', { errorCode: answer.code }));
      return;
    }
    const { preview } = answer;
    // The preview read the policies as they are stored now. A setting another admin changed
    // since this page loaded would be described against a value the page does not show: the
    // page says so, and reviews nothing.
    if (
      preview.changes.some(
        (change) =>
          !change.secret && !samePolicyValue(change.before, saved(change.path))
      )
    ) {
      setPreviewError(t('admin.realm-settings.moved'));
      return;
    }
    setReview({
      operation: POLICY_UPDATE,
      // The save names the ETag the preview read: a realm changed since is refused, not overwritten.
      request: { ...request, headers: { 'if-match': preview.etag } },
      preview,
      labels,
    });
  };

  const startReview = async (prepare?: PreparePatch) => {
    setPreviewError(null);
    setOutcome(false);
    // Before `prepare`, not after it: an edit undone while it waits would still be reviewed.
    setPreviewing(true);
    try {
      const extra = prepare === undefined ? {} : await prepare();
      if (extra !== null) await requestPreview(extra);
    } finally {
      setPreviewing(false);
    }
  };

  const done = useCallback(
    (result: DoneResult) => {
      const answered = (result.data as { readonly policies?: unknown } | null)
        ?.policies;
      setPolicies((current) =>
        isPlainObject(answered)
          ? answered
          : (applyPatch(
              current,
              patchOf(current, drafts)
            ) as RealmPolicyDocument)
      );
      setDrafts(new Map());
      setReview(null);
      setOutcome(true);
      onSaved?.();
    },
    [drafts, onSaved]
  );

  return {
    policies,
    saved,
    value,
    set: (path, next) => {
      setOutcome(false);
      setDrafts((current) => new Map(current).set(path, next));
    },
    errorOf,
    changed,
    invalid,
    busy: review !== null || previewing,
    previewing,
    previewError,
    review,
    outcome,
    startReview,
    cancelReview: () => setReview(null),
    reset: () => {
      setDrafts(new Map());
      setPreviewError(null);
    },
    done,
    fail: (message) => setPreviewError(message),
  };
}

/**
 * A realm settings screen's form: the saved notice, the settings (`children`, each a
 * `RealmSettingRow`), Review and Reset, and the review once the preview is in. From the press of
 * Review until the review is closed, or could not be had, the settings and both buttons wait.
 */
export function PolicyForm({
  editor,
  csrf,
  reviewHeading,
  savedText,
  pending = false,
  blocked = false,
  prepare,
  onReset,
  children,
}: {
  readonly editor: PolicyEditor;
  readonly csrf: string;
  readonly reviewHeading: string;
  readonly savedText: string;
  /** A change the drafts do not hold, such as a new secret, waits too. */
  readonly pending?: boolean;
  /** The screen holds an edit the drafts do not take yet, such as an open form: Review waits. */
  readonly blocked?: boolean;
  /** Run first when the admin presses Review, for a screen that adds to the patch. */
  readonly prepare?: PreparePatch;
  /** Called besides `editor.reset()`. */
  readonly onReset?: () => void;
  readonly children: ReactNode;
}) {
  const { t } = useTranslator();
  const nothing = editor.changed.length === 0 && !pending;
  return (
    <div className="flex flex-col gap-4">
      {editor.outcome ? <ChangeOutcome>{savedText}</ChangeOutcome> : null}
      <fieldset
        disabled={editor.busy}
        className="m-0 flex min-w-0 flex-col gap-6 border-0 p-0"
      >
        {children}
      </fieldset>
      {editor.previewError === null ? null : (
        <Alert variant="error">{editor.previewError}</Alert>
      )}
      <div className="flex flex-wrap gap-2">
        <Button
          type="button"
          disabled={editor.busy || nothing || editor.invalid || blocked}
          loading={editor.previewing}
          onClick={() => void editor.startReview(prepare)}
        >
          {t('admin.administration.review')}
        </Button>
        <Button
          type="button"
          variant="outline"
          disabled={editor.busy || nothing}
          onClick={() => {
            editor.reset();
            onReset?.();
          }}
        >
          {t('admin.realm-settings.reset')}
        </Button>
      </div>
      {editor.review === null ? null : (
        <ChangeReview
          heading={reviewHeading}
          change={editor.review}
          csrf={csrf}
          onCancel={editor.cancelReview}
          onDone={editor.done}
        />
      )}
    </div>
  );
}

/** A section of a settings screen: its heading, what it says, and its settings. */
export function SettingsSection({
  heading,
  body,
  children,
}: {
  readonly heading: string;
  readonly body?: ReactNode;
  readonly children: ReactNode;
}) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="flex flex-col gap-2">
      <h2 id={id} className="text-foreground text-lg font-semibold">
        {heading}
      </h2>
      {body === undefined ? null : (
        <div className="text-body text-sm">{body}</div>
      )}
      <div className="flex flex-col">{children}</div>
    </section>
  );
}

/** The look of a native text field or select. */
export const FIELD_CLASS =
  'rounded-control border-input bg-background text-foreground min-h-10 w-full max-w-full border px-2 text-sm sm:max-w-96 disabled:opacity-60';

/** The look of a native checkbox. */
const CHECKBOX_CLASS = 'accent-primary mt-0.5 size-5 shrink-0';

/** The text a number draft shows: a number as written, a string as typed. */
const numberText = (value: unknown) =>
  typeof value === 'number'
    ? String(value)
    : typeof value === 'string'
      ? value
      : '';

/** What a number field typed: a whole number, or the text as typed, which its check refuses. */
const typedNumber = (text: string): number | string =>
  /^\d{1,15}$/.test(text) ? Number(text) : text;

/** A whole number: its draft is the number, or the text typed, which the setting's check refuses. */
export function IntegerControl({
  field,
  value,
  onChange,
  min,
  max,
}: {
  readonly field: SettingControlProps;
  readonly value: unknown;
  readonly onChange: (value: unknown) => void;
  readonly min: number;
  readonly max: number;
}) {
  return (
    <input
      {...field}
      type="number"
      inputMode="numeric"
      min={min}
      max={max}
      step={1}
      value={numberText(value)}
      onChange={(event) => onChange(typedNumber(event.target.value))}
      className={FIELD_CLASS}
    />
  );
}

/**
 * A whole number or none (`null`): the number field, and a checkbox under it that takes the
 * number away. Unticked, the field starts from `fallback`.
 */
export function NullableIntegerControl({
  field,
  value,
  onChange,
  min,
  max,
  noneLabel,
  fallback,
}: {
  readonly field: SettingControlProps;
  readonly value: unknown;
  readonly onChange: (value: unknown) => void;
  readonly min: number;
  readonly max: number;
  /** The checkbox's label: "No limit". */
  readonly noneLabel: string;
  readonly fallback: number;
}) {
  const noneId = useId();
  const none = value === null || value === undefined;
  return (
    <div className="flex flex-col gap-2">
      <input
        {...field}
        type="number"
        inputMode="numeric"
        min={min}
        max={max}
        step={1}
        disabled={none}
        value={none ? '' : numberText(value)}
        onChange={(event) => onChange(typedNumber(event.target.value))}
        className={FIELD_CLASS}
      />
      <div className="flex items-start gap-2">
        <input
          id={noneId}
          type="checkbox"
          checked={none}
          onChange={(event) => onChange(event.target.checked ? null : fallback)}
          className={CHECKBOX_CLASS}
        />
        <label htmlFor={noneId} className="text-foreground text-sm">
          {noneLabel}
        </label>
      </div>
    </div>
  );
}

/** On or off: a checkbox, with what ticking it means beside it. */
export function BooleanControl({
  field,
  value,
  onChange,
  text,
}: {
  readonly field: SettingControlProps;
  readonly value: unknown;
  readonly onChange: (value: boolean) => void;
  /** What ticking it means, beside it. */
  readonly text: string;
}) {
  return (
    <div className="flex items-start gap-2">
      <input
        {...field}
        type="checkbox"
        checked={value === true}
        onChange={(event) => onChange(event.target.checked)}
        className={CHECKBOX_CLASS}
      />
      <label htmlFor={field.id} className="text-foreground text-sm">
        {text}
      </label>
    </div>
  );
}

/** One line of text; with `nullable`, an empty field is no value (`null`). */
export function TextControl({
  field,
  value,
  onChange,
  nullable = false,
  type = 'text',
  autoComplete = 'off',
}: {
  readonly field: SettingControlProps;
  readonly value: unknown;
  readonly onChange: (value: string | null) => void;
  readonly nullable?: boolean;
  readonly type?: 'text' | 'email' | 'url';
  readonly autoComplete?: string;
}) {
  return (
    <input
      {...field}
      type={type}
      autoComplete={autoComplete}
      spellCheck={false}
      value={typeof value === 'string' ? value : ''}
      onChange={(event) =>
        onChange(
          nullable && event.target.value === '' ? null : event.target.value
        )
      }
      className={FIELD_CLASS}
    />
  );
}

/** One of a few values: a native select. */
export function SelectControl({
  field,
  value,
  onChange,
  options,
}: {
  readonly field: SettingControlProps;
  readonly value: unknown;
  readonly onChange: (value: string) => void;
  readonly options: readonly {
    readonly value: string;
    readonly label: string;
  }[];
}) {
  return (
    <select
      {...field}
      value={typeof value === 'string' ? value : ''}
      onChange={(event) => onChange(event.target.value)}
      className={FIELD_CLASS}
    >
      {options.map((option) => (
        <option key={option.value} value={option.value}>
          {option.label}
        </option>
      ))}
    </select>
  );
}

/**
 * The locales a by-locale setting edits: the installed ones (`installedLocales()`), then any
 * other the stored value already names, so none of the realm's text is out of reach.
 */
export function editableLocales(
  installed: readonly string[],
  stored: unknown
): string[] {
  const named = isPlainObject(stored) ? Object.keys(stored) : [];
  return [...new Set([...installed, ...named])];
}

/**
 * Which locale a by-locale setting edits: a native select once there is more than one locale to
 * edit; with one, nothing, and the setting edits that one.
 */
export function LocaleChoice({
  label,
  locales,
  value,
  onChange,
  nameOf,
}: {
  readonly label: string;
  readonly locales: readonly string[];
  readonly value: string;
  readonly onChange: (locale: string) => void;
  readonly nameOf: (locale: string) => string;
}) {
  const id = useId();
  if (locales.length < 2) return null;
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
        {locales.map((locale) => (
          <option key={locale} value={locale} lang={locale}>
            {nameOf(locale)}
          </option>
        ))}
      </select>
    </div>
  );
}
