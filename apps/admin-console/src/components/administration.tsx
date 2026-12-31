import type { AdminSchemas } from '@qauth-labs/admin';
import { ADMIN_PERMISSION_CATALOG } from '@qauth-labs/shared-admin-settings';
import { Alert, Button, Heading, Label, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import {
  type ChangeDirection,
  type ChangePreviewData,
  DiffBeforeSave,
} from '@qauth-labs/ui/interactive';
import { type ReactNode, useEffect, useId, useRef, useState } from 'react';

import type { ListFailure, SecurityMap } from '../server/administration';
import type { ConsoleView } from '../server/console-data';
import type { OperationRequestInput, StepUpResult } from '../server/step-up';
import {
  type ReviewEnd,
  useFocusWhenLost,
  useReviewFocus,
} from './review-focus';
import { useStepUpState } from './settings';
import { ApprovalNotice, StepUpOutcome, useSecurityOperation } from './step-up';

/**
 * THE ADMINISTRATION SCREENS' GLUE (#679): the admins, admin roles and
 * service accounts screens propose each change as a {@link ProposedChange},
 * which {@link ChangeReview} shows as a diff (`DiffBeforeSave`) and runs
 * through the step-up (`StepUpDialog` and the console's step-up function).
 *
 * The admin API previews only realm policy changes (#589), so a screen
 * describes the other changes itself, from the request it will send
 * ({@link describedChange}): each field the request sets, before and after,
 * and which way it moves. Whether the operation is a security operation is
 * the admin API document's word, which the loader reads
 * (`server/administration.ts`); whether a second admin's approval is
 * recommended or mandatory is the approval's, once filed, which the step-up
 * shows.
 */

/** A change a screen proposes: the operation, its request, and the diff reviewed before it runs. */
export interface ProposedChange {
  readonly operation: string;
  readonly request: OperationRequestInput;
  readonly preview: ChangePreviewData;
  /** Each changed field's name, by its path. */
  readonly labels: Readonly<Record<string, string>>;
}

/** One field a described change sets. */
export interface DescribedField {
  readonly path: string;
  readonly label: string;
  readonly before: unknown;
  readonly after: unknown;
  /** Which way it moves: more power for someone loosens, less tightens. */
  readonly direction: ChangeDirection;
}

/**
 * A change the admin API previews none of, described from its request: a
 * security operation, as the admin API document says `security` marks it,
 * runs only with an approval; whether a second admin's is mandatory is the
 * filed approval's to say.
 */
export function describedChange(
  operation: string,
  request: OperationRequestInput,
  security: SecurityMap,
  fields: readonly DescribedField[]
): ProposedChange {
  // An operation the document does not list is treated as one: the admin API decides it.
  const changeClass = security[operation] === false ? 'write' : 'security';
  return {
    operation,
    request,
    labels: Object.fromEntries(
      fields.map((field) => [field.path, field.label])
    ),
    preview: {
      class: changeClass,
      approvalRequired: changeClass === 'security',
      twoAdmin: null,
      eligibleApprovers: null,
      changes: fields.map((field) => ({
        path: field.path,
        before: field.before,
        after: field.after,
        direction: field.direction,
        class: changeClass,
        secret: false,
      })),
    },
  };
}

/** What a finished operation answered. */
export type DoneResult = Extract<StepUpResult, { readonly kind: 'done' }>;

/** A change the admin API refused, as the step-up function answers it. */
export type RefusedResult = Extract<StepUpResult, { readonly kind: 'refused' }>;

/**
 * The review of a proposed change: its diff, then Save, which opens the
 * step-up dialog for a security operation. `onDone` is called once, with the
 * admin API's answer, when the operation ran; any other ending stays on the
 * page, in the dialog and under the diff. While the operation runs or waits
 * for its approval, Back stays disabled and the approval's notice stays under
 * the diff, with its link, once the dialog is closed: the change can still
 * run, and its answer (a new admin's one-time enrolment link) is shown only
 * once the review is still there to take it.
 *
 * A save that got no answer may have run or not: the review says so under the
 * diff, also once the dialog is closed, until the next save is sent.
 *
 * The review takes the focus when it opens and gives it back when it closes (`review-focus.ts`), so
 * no page moves the focus for it.
 */
export function ChangeReview({
  heading,
  change,
  csrf,
  onCancel,
  onDone,
  onRefused,
  onUnanswered,
  children,
}: {
  readonly heading: string;
  readonly change: ProposedChange;
  readonly csrf: string;
  readonly onCancel: () => void;
  readonly onDone: (result: DoneResult) => void;
  /** Called once when the admin API refuses the change, besides the refusal the review shows. */
  readonly onRefused?: (result: RefusedResult) => void;
  /** Called for each save that got no answer, so that it may have run or not. */
  readonly onUnanswered?: () => void;
  /** What the change is, above the diff. */
  readonly children?: ReactNode;
}) {
  const headingId = useId();
  const { t } = useTranslator();
  const end = useRef<ReviewEnd>('closed');
  const block = useReviewFocus(change, end);
  const { state, run, reset } = useSecurityOperation(csrf);
  const stepUpState = useStepUpState(state);
  const result = state.kind === 'finished' ? state.result : undefined;
  const waiting = state.kind === 'waiting' ? state.approval : undefined;
  // Kept apart from `state`, which Save resets as it opens the dialog again: nothing was sent then.
  const [lost, setLost] = useState(false);
  const reported = useRef(false);
  useEffect(() => {
    if (result?.kind === 'done' && !reported.current) {
      reported.current = true;
      end.current = 'saved';
      onDone(result);
    }
  }, [result, onDone]);
  const refusal = result?.kind === 'refused' ? result : undefined;
  useEffect(() => {
    if (refusal !== undefined) onRefused?.(refusal);
  }, [refusal, onRefused]);
  const start = (note?: string) => {
    setLost(false);
    void run(change.operation, change.request, note).then((answer) => {
      if (answer !== undefined) return;
      setLost(true);
      onUnanswered?.();
    });
  };
  const leave = () => {
    end.current = 'left';
    onCancel();
  };
  return (
    <div ref={block} tabIndex={-1} className="outline-none">
      <section
        aria-labelledby={headingId}
        data-change={change.operation}
        className="rounded-surface border-border flex flex-col gap-4 border p-4"
      >
        <Heading level={2} id={headingId}>
          {heading}
        </Heading>
        {children}
        <DiffBeforeSave
          preview={change.preview}
          labelOf={(path) => change.labels[path]}
          onSave={() => start()}
          onCancel={leave}
          saving={state.kind === 'running' || waiting !== undefined}
          stepUp={{ state: stepUpState, onStart: start, onOpen: reset }}
        />
        {waiting === undefined ? null : <ApprovalNotice approval={waiting} />}
        {result !== undefined && result.kind !== 'done' ? (
          <StepUpOutcome result={result} />
        ) : null}
        {lost ? <Alert variant="error">{t('admin.step-up.lost')}</Alert> : null}
      </section>
    </div>
  );
}

/** What a list the admin API refused or failed to answer says. */
export function ListFailureNotice({
  failure,
  refused,
}: {
  readonly failure: ListFailure;
  /** What the refusal says: the admin's role does not let them read the list. */
  readonly refused: string;
}) {
  const { t } = useTranslator();
  if (failure.kind === 'refused')
    return <Alert variant="info">{refused}</Alert>;
  return (
    <Alert variant="error">
      {t('admin.administration.failed')}
      {failure.traceId === null ? null : (
        <>
          {' '}
          {t('admin.server-info.failed-trace', { traceId: failure.traceId })}
        </>
      )}
    </Alert>
  );
}

/** A time as the admin API gives it, as a date and time in UTC, so the server and the browser agree. */
export function useUtcTime(): (value: string) => string {
  const { formatDate } = useTranslator();
  return (value) =>
    formatDate(new Date(value), {
      dateStyle: 'long',
      timeStyle: 'short',
      timeZone: 'UTC',
    });
}

/** The built-in admin roles, as the generated catalog lists them. */
export const BUILT_IN_ROLES = ADMIN_PERMISSION_CATALOG.builtInRoles;

/** A grant's role as the screens name it: the built-in role's name, or the custom role's. */
export function roleName(role: AdminSchemas.AdminGrant['role']): string {
  if ('builtIn' in role) return role.builtIn;
  return role.name ?? role.customRoleId;
}

/** What a grant covers: the realm of the path, another realm, or every realm. */
export function useGrantTarget(
  view: ConsoleView
): (targetRealmId: string | null) => string {
  const { t } = useTranslator();
  return (targetRealmId) => {
    if (targetRealmId === null) return t('admin.administration.every-realm');
    const realm = view.realms.find(
      (candidate) => candidate.id === targetRealmId
    );
    return realm?.name ?? targetRealmId;
  };
}

/** A role a grant names, as the admin API takes it. */
export type RoleReference =
  | { readonly builtIn: string }
  | { readonly customRoleId: string };

/** The role and the target a new grant names. */
export interface GrantChoice {
  readonly role: RoleReference;
  /** The role's name on the screen. */
  readonly roleName: string;
  /** The realm the grant covers, `null` for every realm; the realm of the path when it is that one. */
  readonly targetRealmId: string | null;
}

/** The members of a grant request: `targetRealmId` or `everyRealm`, or neither for the realm of the path. */
export function grantRequestOf(
  choice: GrantChoice,
  pathRealmId: string
): Record<string, unknown> {
  return {
    role: choice.role,
    ...(choice.targetRealmId === null
      ? { everyRealm: true }
      : choice.targetRealmId === pathRealmId
        ? {}
        : { targetRealmId: choice.targetRealmId }),
  };
}

/** One choice of a {@link NativeSelect}. */
export interface NativeOption {
  readonly value: string;
  readonly label: string;
  readonly disabled?: boolean;
}

/**
 * A native `<select>` with its label, help and error. The administration
 * screens use it, and {@link NativeCheckbox}, in place of the design
 * system's React Aria select and checkbox: React Aria's press handling adds a
 * `<style>` element to the page, which the console's policy (`style-src
 * 'self'`) refuses (#679). The dialogs keep the design system's components.
 */
export function NativeSelect({
  label,
  options,
  value,
  onChange,
  description,
  error,
}: {
  readonly label: string;
  readonly options: readonly NativeOption[];
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly description?: string;
  readonly error?: string;
}) {
  const id = useId();
  const help = error ?? description;
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <select
        id={id}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        aria-describedby={help === undefined ? undefined : `${id}-help`}
        aria-invalid={error === undefined ? undefined : true}
        className="rounded-control border-input bg-background text-foreground min-h-10 max-w-full border px-2 text-sm sm:max-w-96"
      >
        {options.map((option) => (
          <option
            key={option.value}
            value={option.value}
            disabled={option.disabled}
          >
            {option.label}
          </option>
        ))}
      </select>
      {help === undefined ? null : (
        <p
          id={`${id}-help`}
          className={
            error === undefined
              ? 'text-muted-foreground text-sm'
              : 'text-destructive text-sm'
          }
        >
          {help}
        </p>
      )}
    </div>
  );
}

/** A native checkbox with its label and help: see {@link NativeSelect}. */
export function NativeCheckbox({
  checked,
  onChange,
  description,
  disabled = false,
  children,
}: {
  readonly checked: boolean;
  readonly onChange: (checked: boolean) => void;
  readonly description?: string;
  readonly disabled?: boolean;
  readonly children: ReactNode;
}) {
  const id = useId();
  return (
    <div className="flex items-start gap-2">
      <input
        id={id}
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(event) => onChange(event.target.checked)}
        aria-describedby={description === undefined ? undefined : `${id}-help`}
        className="accent-primary mt-0.5 size-5 shrink-0"
      />
      <div className="flex min-w-0 flex-col gap-0.5">
        <label
          htmlFor={id}
          className="text-foreground text-sm font-medium wrap-anywhere"
        >
          {children}
        </label>
        {description === undefined ? null : (
          <p id={`${id}-help`} className="text-muted-foreground text-sm">
            {description}
          </p>
        )}
      </div>
    </div>
  );
}

/** The value a role option carries. */
const builtInValue = (name: string) => `built-in:${name}`;
const customValue = (id: string) => `custom:${id}`;

/**
 * The fields of a new grant: the role, built-in or a custom role of the
 * realm, and, on the operator realm, the realm it covers: this realm,
 * another, or every realm. A custom role is granted on its own realm only,
 * and `account-closer` never on every realm, as the admin API rules (#510).
 */
export function GrantFields({
  view,
  customRoles,
  onReview,
  onCancel,
  reviewLabel,
  children,
}: {
  readonly view: ConsoleView;
  readonly customRoles: readonly AdminSchemas.AdminRole[] | null;
  readonly onReview: (choice: GrantChoice) => void;
  readonly onCancel: () => void;
  readonly reviewLabel: string;
  /** More fields, before the role. */
  readonly children?: ReactNode;
}) {
  const { t } = useTranslator();
  const realm = view.selected;
  const [role, setRole] = useState<string>(builtInValue('viewer'));
  const [target, setTarget] = useState<string>(realm.id);
  const [error, setError] = useState<string | undefined>();
  const custom = role.startsWith('custom:');
  const everyRealmAllowed = !custom && role !== builtInValue('account-closer');
  const roleOptions = [
    ...BUILT_IN_ROLES.map((entry) => ({
      value: builtInValue(entry.name),
      label: entry.name,
    })),
    ...(customRoles ?? []).map((entry) => ({
      value: customValue(entry.id),
      label: entry.disabled
        ? t('admin.administration.role-disabled', { role: entry.name })
        : entry.name,
      disabled: entry.disabled,
    })),
  ];
  const targetOptions = [
    ...view.realms.map((entry) => ({
      value: entry.id,
      label:
        entry.id === realm.id
          ? t('admin.administration.this-realm', { realm: entry.name })
          : entry.name,
      disabled: custom && entry.id !== realm.id,
    })),
    {
      value: '*',
      label: t('admin.administration.every-realm'),
      disabled: !everyRealmAllowed,
    },
  ];
  const description = BUILT_IN_ROLES.find(
    (entry) => builtInValue(entry.name) === role
  )?.description;
  const review = () => {
    if (role === '') {
      setError(t('admin.administration.role-required'));
      return;
    }
    const effectiveTarget =
      custom || (target === '*' && !everyRealmAllowed) ? realm.id : target;
    const label =
      roleOptions.find((option) => option.value === role)?.label ?? role;
    setError(undefined);
    onReview({
      role: custom
        ? { customRoleId: role.slice('custom:'.length) }
        : { builtIn: role.slice('built-in:'.length) },
      roleName: label,
      targetRealmId: effectiveTarget === '*' ? null : effectiveTarget,
    });
  };
  return (
    <div className="flex flex-col gap-4">
      {children}
      <NativeSelect
        label={t('admin.administration.role')}
        options={roleOptions}
        value={role}
        onChange={setRole}
        error={error}
        description={description}
      />
      {realm.operator ? (
        <NativeSelect
          label={t('admin.administration.target')}
          options={targetOptions}
          value={custom ? realm.id : target}
          onChange={setTarget}
          description={t('admin.administration.target-help')}
        />
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button type="button" onClick={review}>
          {reviewLabel}
        </Button>
        <Button type="button" variant="outline" onClick={onCancel}>
          {t('admin.administration.cancel')}
        </Button>
      </div>
    </div>
  );
}

/** A finished change, as the page says it: an `Alert` that takes the focus, so a screen reader hears it. */
export function ChangeOutcome({ children }: { readonly children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.focus();
  }, []);
  return (
    <div ref={ref} tabIndex={-1} data-outcome className="outline-none">
      <Alert variant="success">{children}</Alert>
    </div>
  );
}

/**
 * The page's word that what it shows changed since it loaded, with the link that loads it again. It
 * takes the focus when it appears, or once the review a refusal left open is closed.
 */
export function OutOfDateNotice({
  children,
}: {
  readonly children: ReactNode;
}) {
  const ref = useFocusWhenLost();
  return (
    <Alert
      ref={ref}
      variant="warning"
      tabIndex={-1}
      data-out-of-date
      className="outline-none"
    >
      {children}
    </Alert>
  );
}

/** The heading of a screen, its explanation under it. */
export function ScreenHeading({
  id,
  heading,
  body,
  className,
}: {
  readonly id: string;
  readonly heading: string;
  readonly body: string;
  /** Classes of the heading, such as `wrap-anywhere` for one that may be a URL. */
  readonly className?: string;
}) {
  return (
    <>
      <Heading level={1} id={id} className={className}>
        {heading}
      </Heading>
      <Text>{body}</Text>
    </>
  );
}
