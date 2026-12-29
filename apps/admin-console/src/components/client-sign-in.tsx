import type { AdminSchemas } from '@qauth-labs/admin';
import { Alert, Text } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { useState } from 'react';

import type { RealmClientLimits, RealmSignIn } from '../server/clients';
import {
  CheckControl,
  ChoicesControl,
  ClientFormFrame,
  ClientSettingRow,
  lifetimeIn,
  SelectControl,
  TextControl,
} from './clients';

/**
 * A CLIENT'S OWN SIGN-IN POLICY (#1511, ADR-020 §2 B): the form on its Settings
 * tab. The four settings of the realm's sign-in policy, each left at the
 * realm's or set to ask for more: which methods sign a person in to this
 * client, who needs a second factor, whether a sign-in starts at a passkey,
 * and how long one counts as fresh.
 *
 * The form offers nothing looser than the realm's, and refuses a value it
 * holds that became looser since the realm asked for more. The admin API
 * checks it again, and the sign-in engine applies the stricter of the two on
 * every step whatever is stored.
 */

type SignInPolicy = AdminSchemas.AdminClientSignInPolicy;

/** The sign-in methods, in the order the realm's own screen lists them. */
const METHODS = ['password', 'passkey', 'wallet', 'upstream'] as const;
type Method = (typeof METHODS)[number];

/** The MFA policies, the laxest first. */
const MFA_MODES = [
  'off',
  'optional',
  'required_for_admins',
  'required',
] as const;
type MfaMode = (typeof MFA_MODES)[number];

/** How long a sign-in may count as fresh, in seconds: a minute to an hour. */
const FRESH_MIN_SECONDS = 60;
const FRESH_MAX_SECONDS = 3_600;

/** A method's name. Each key is written out, so the catalog check reads it. */
function methodName(t: Translator['t'], method: Method): string {
  switch (method) {
    case 'password':
      return t('admin.sign-in.method.password');
    case 'passkey':
      return t('admin.sign-in.method.passkey');
    case 'wallet':
      return t('admin.sign-in.method.wallet');
    case 'upstream':
      return t('admin.sign-in.method.upstream');
  }
}

/** An MFA policy's name. Each key is written out, so the catalog check reads it. */
function mfaName(t: Translator['t'], mode: MfaMode): string {
  switch (mode) {
    case 'off':
      return t('admin.sign-in.mfa.off');
    case 'optional':
      return t('admin.sign-in.mfa.optional');
    case 'required_for_admins':
      return t('admin.sign-in.mfa.required-for-admins');
    case 'required':
      return t('admin.sign-in.mfa.required');
  }
}

/** Whether a sign-in starts at a passkey, in words. */
const passkeyFirstName = (t: Translator['t'], first: boolean) =>
  first
    ? t('admin.clients.sign-in.passkey-first.yes')
    : t('admin.clients.sign-in.passkey-first.no');

/** What the sign-in form edits; `''` leaves a setting at the realm's. */
export interface SignInDraft {
  /** Whether every method the realm allows signs a person in to the client. */
  readonly everyMethod: boolean;
  readonly methods: readonly string[];
  readonly mfa: string;
  readonly passkeyFirst: '' | 'true' | 'false';
  readonly freshSignInSeconds: string;
}

export function signInDraftOf(policy: SignInPolicy | null): SignInDraft {
  const fresh = policy?.stepUp.freshSignInSeconds ?? null;
  return {
    everyMethod: policy === null || policy.methods === null,
    methods: [...(policy?.methods ?? [])],
    mfa: policy?.mfa ?? '',
    passkeyFirst:
      policy === null || policy.passkeyFirst === null
        ? ''
        : policy.passkeyFirst
          ? 'true'
          : 'false',
    freshSignInSeconds: fresh === null ? '' : String(fresh),
  };
}

/** Whether two lists hold the same entries, in any order. */
const sameEntries = (
  a: readonly string[] | null,
  b: readonly string[] | null
) =>
  a === null || b === null
    ? a === b
    : a.length === b.length && a.every((entry) => b.includes(entry));

/** The members of the policy the draft changes; none when it changes nothing. */
export function signInPatchOf(
  policy: SignInPolicy | null,
  draft: SignInDraft
): Record<string, unknown> {
  const patch: Record<string, unknown> = {};
  const methods = draft.everyMethod
    ? null
    : METHODS.filter((method) => draft.methods.includes(method));
  if (!sameEntries(methods, policy?.methods ?? null))
    patch['methods'] = methods;
  const mfa = draft.mfa === '' ? null : draft.mfa;
  if (mfa !== (policy?.mfa ?? null)) patch['mfa'] = mfa;
  const passkeyFirst =
    draft.passkeyFirst === '' ? null : draft.passkeyFirst === 'true';
  if (passkeyFirst !== (policy?.passkeyFirst ?? null))
    patch['passkeyFirst'] = passkeyFirst;
  const fresh = lifetimeIn(draft.freshSignInSeconds);
  if (fresh !== (policy?.stepUp.freshSignInSeconds ?? null)) {
    patch['stepUp'] = { freshSignInSeconds: fresh };
  }
  return patch;
}

/** The settings of the form a draft may get wrong. */
type SignInSetting = 'methods' | 'mfa' | 'passkeyFirst' | 'freshSignInSeconds';

/** The reasons the form finds, as each setting shows them. */
export type SignInProblem =
  | { readonly kind: 'choose-one' }
  | { readonly kind: 'not-allowed'; readonly methods: readonly Method[] }
  | { readonly kind: 'looser' }
  | { readonly kind: 'seconds'; readonly min: number; readonly max: number };

/** The longest a sign-in may count as fresh for a client of the realm. */
const freshMaxOf = (realm: RealmSignIn | null) =>
  Math.min(
    FRESH_MAX_SECONDS,
    realm?.stepUp.freshSignInSeconds ?? FRESH_MAX_SECONDS
  );

/** Whether an MFA policy asks for less than the realm's. */
const laxerMfa = (mode: string, realm: RealmSignIn | null) =>
  realm !== null &&
  (MFA_MODES as readonly string[]).indexOf(mode) <
    MFA_MODES.indexOf(realm.mfa as MfaMode);

/**
 * What the draft gets wrong before anything is asked: no method at all, a value looser than the
 * realm's, or a window that is no whole number of seconds in its bounds. Without the realm's
 * policy, what is looser is the admin API's to say.
 */
export function signInProblemsOf(
  draft: SignInDraft,
  realm: RealmSignIn | null
): Partial<Record<SignInSetting, SignInProblem>> {
  const problems: Partial<Record<SignInSetting, SignInProblem>> = {};
  if (!draft.everyMethod) {
    const refused = METHODS.filter(
      (method) =>
        draft.methods.includes(method) &&
        realm !== null &&
        !realm.methods.includes(method)
    );
    if (draft.methods.length === 0) problems.methods = { kind: 'choose-one' };
    else if (refused.length > 0)
      problems.methods = { kind: 'not-allowed', methods: refused };
  }
  if (draft.mfa !== '' && laxerMfa(draft.mfa, realm))
    problems.mfa = { kind: 'looser' };
  if (draft.passkeyFirst === 'false' && realm?.passkeyFirst === true) {
    problems.passkeyFirst = { kind: 'looser' };
  }
  const fresh = lifetimeIn(draft.freshSignInSeconds);
  const max = freshMaxOf(realm);
  if (fresh !== null && !(fresh >= FRESH_MIN_SECONDS && fresh <= max)) {
    problems.freshSignInSeconds = {
      kind: 'seconds',
      min: FRESH_MIN_SECONDS,
      max,
    };
  }
  return problems;
}

/**
 * A client's sign-in policy in words, for the review of a change: each setting it holds with its
 * value, or that it follows the realm's.
 */
export function useSignInPolicyText(): (policy: unknown) => string {
  const { t, formatNumber } = useTranslator();
  return (value) => {
    if (value === null || typeof value !== 'object')
      return t('admin.clients.sign-in.follows');
    const policy = value as SignInPolicy;
    const fresh = policy.stepUp.freshSignInSeconds;
    return [
      policy.methods === null
        ? null
        : t('admin.clients.sign-in.diff.methods', {
            methods: policy.methods
              .map((method) => methodName(t, method))
              .join(', '),
          }),
      policy.mfa === null
        ? null
        : t('admin.clients.sign-in.diff.mfa', { mode: mfaName(t, policy.mfa) }),
      policy.passkeyFirst === null
        ? null
        : t('admin.clients.sign-in.diff.passkey-first', {
            value: passkeyFirstName(t, policy.passkeyFirst),
          }),
      fresh === null
        ? null
        : t('admin.clients.sign-in.diff.fresh', {
            seconds: formatNumber(fresh),
          }),
    ]
      .filter((line) => line !== null)
      .join('; ');
  };
}

/** The Settings tab's sign-in form. `onReview` is not called while the draft has a problem. */
export function ClientSignInForm({
  client,
  limits,
  locked,
  onReview,
}: {
  readonly client: AdminSchemas.AdminClient;
  readonly limits: RealmClientLimits | null;
  readonly locked: boolean;
  /** Review the patch: `false` when it changes nothing. */
  readonly onReview: (patch: Record<string, unknown>) => boolean;
}) {
  const { t, formatNumber } = useTranslator();
  const realm = limits?.signIn ?? null;
  const held = client.signInPolicy;
  const [draft, setDraft] = useState<SignInDraft>(() => signInDraftOf(held));
  const [problems, setProblems] = useState<
    Partial<Record<SignInSetting, SignInProblem>>
  >({});
  const [unchanged, setUnchanged] = useState(false);
  const set = <K extends keyof SignInDraft>(key: K, value: SignInDraft[K]) =>
    setDraft((current) => ({ ...current, [key]: value }));
  const methodNames = (methods: readonly string[]) =>
    METHODS.filter((method) => methods.includes(method))
      .map((method) => methodName(t, method))
      .join(', ');
  const error = (setting: SignInSetting) => {
    const problem = problems[setting];
    if (problem === undefined) return {};
    switch (problem.kind) {
      case 'choose-one':
        return { error: t('admin.realm-settings.choose-one') };
      case 'not-allowed':
        return {
          error: t('admin.clients.sign-in.problem.not-allowed', {
            methods: methodNames(problem.methods),
          }),
        };
      case 'looser':
        return { error: t('admin.clients.sign-in.problem.looser') };
      case 'seconds':
        return {
          error: t('admin.realm-settings.integer', {
            min: problem.min,
            max: problem.max,
          }),
        };
    }
  };
  // The methods the realm allows, and one the client still names that the realm no longer does.
  const offeredMethods = METHODS.filter(
    (method) =>
      realm === null ||
      realm.methods.includes(method) ||
      held?.methods?.includes(method) === true
  );
  // The policies at least as strict as the realm's, and a laxer one the client still holds.
  const offeredModes = MFA_MODES.filter(
    (mode) => !laxerMfa(mode, realm) || held?.mfa === mode
  );
  const fallback = (value: string | null) =>
    value === null
      ? t('admin.clients.sign-in.realm-unknown')
      : t('admin.clients.sign-in.realm-value', { value });
  return (
    <ClientFormFrame
      heading={t('admin.clients.sign-in.heading')}
      body={t('admin.clients.sign-in.body')}
      locked={locked}
      onSubmit={() => {
        const found = signInProblemsOf(draft, realm);
        setProblems(found);
        setUnchanged(false);
        if (Object.keys(found).length > 0) return;
        const patch = signInPatchOf(held, draft);
        if (
          Object.keys(patch).length === 0 ||
          !onReview({ signInPolicy: patch })
        ) {
          setUnchanged(true);
        }
      }}
    >
      {Object.keys(problems).length > 0 ? (
        <Alert variant="error">{t('admin.clients.problem.summary')}</Alert>
      ) : null}
      {unchanged ? (
        <Alert variant="info">{t('admin.clients.unchanged')}</Alert>
      ) : null}
      <ClientSettingRow
        field="signInPolicy.methods"
        value={held?.methods ?? null}
        {...error('methods')}
        control={(field) => (
          <div className="flex flex-col gap-3">
            <CheckControl
              field={field}
              checked={draft.everyMethod}
              onChange={(value) => set('everyMethod', value)}
              disabled={locked}
            >
              {realm === null
                ? t('admin.clients.sign-in.every-method')
                : t('admin.clients.sign-in.every-method-of', {
                    methods: methodNames(realm.methods),
                  })}
            </CheckControl>
            {draft.everyMethod ? null : (
              <ChoicesControl
                field={{
                  id: `${field.id}-methods`,
                  'aria-describedby': field['aria-describedby'],
                }}
                legend={t('admin.clients.sign-in.only-methods')}
                chosen={draft.methods}
                onChange={(value) => set('methods', value)}
                disabled={locked}
                options={offeredMethods.map((method) => ({
                  value: method,
                  label: methodName(t, method),
                }))}
              />
            )}
          </div>
        )}
      />
      <ClientSettingRow
        field="signInPolicy.mfa"
        value={held?.mfa ?? null}
        {...error('mfa')}
        control={(field) => (
          <SelectControl
            field={field}
            value={draft.mfa}
            onChange={(value) => set('mfa', value)}
            disabled={locked}
            options={[
              {
                value: '',
                label: fallback(realm === null ? null : mfaName(t, realm.mfa)),
              },
              ...offeredModes.map((mode) => ({
                value: mode,
                label: mfaName(t, mode),
              })),
            ]}
          />
        )}
      />
      <ClientSettingRow
        field="signInPolicy.passkeyFirst"
        value={held?.passkeyFirst ?? null}
        {...error('passkeyFirst')}
        control={(field) => (
          <SelectControl
            field={field}
            value={draft.passkeyFirst}
            onChange={(value) =>
              set('passkeyFirst', value as SignInDraft['passkeyFirst'])
            }
            disabled={locked}
            options={[
              {
                value: '',
                label: fallback(
                  realm === null
                    ? null
                    : passkeyFirstName(t, realm.passkeyFirst)
                ),
              },
              { value: 'true', label: passkeyFirstName(t, true) },
              // Asking for no passkey first asks for nothing: only a client that holds it shows it.
              ...(held?.passkeyFirst === false
                ? [{ value: 'false', label: passkeyFirstName(t, false) }]
                : []),
            ]}
          />
        )}
      />
      <ClientSettingRow
        field="signInPolicy.stepUp.freshSignInSeconds"
        value={held?.stepUp.freshSignInSeconds ?? null}
        {...error('freshSignInSeconds')}
        control={(field) => (
          <div className="flex flex-col gap-1">
            <TextControl
              field={field}
              value={draft.freshSignInSeconds}
              onChange={(value) => set('freshSignInSeconds', value)}
              disabled={locked}
              inputMode="numeric"
            />
            <Text className="text-muted-foreground text-sm">
              {realm === null
                ? t('admin.clients.sign-in.fresh-unknown')
                : t('admin.clients.sign-in.fresh-realm', {
                    seconds: formatNumber(realm.stepUp.freshSignInSeconds),
                  })}
            </Text>
          </div>
        )}
      />
    </ClientFormFrame>
  );
}
