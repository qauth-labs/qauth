import { SIGN_IN_FACTS } from '@qauth-labs/shared-admin-settings';
import { Alert, Link } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { type ReactNode, useId } from 'react';

import { choicesCheck, ChoicesControl, linesCheck, LinesControl } from './list-controls';
import {
  BooleanControl,
  integerCheck,
  IntegerControl,
  PolicyForm,
  SelectControl,
  SettingsSection,
  usePolicyEditor,
} from './realm-policy';
import type { PolicyScreenProps } from './realm-settings';
import { RealmSettingRow } from './settings';

/**
 * THE SIGN-IN POLICY, PASSWORD, BRUTE-FORCE, ENVIRONMENT AND SELF-REGISTRATION
 * SCREENS (#696, ADR-020 §2 B and §3): each edits some of the realm's policies
 * with the editor of `realm-policy.tsx`, every setting with its explanation,
 * docs link and default mark (`RealmSettingRow`), as the screens of #695 do.
 * A change that tightens a setting is a write and saves at once; one that
 * loosens it is a security operation, which the admin's passkey approves after
 * the diff, and a second admin too where the realm's two-admin rule names it.
 *
 * What the server's code fixes, never a realm, each screen shows read-only
 * beside the settings (`FactRow`): the passkey relying party, the authenticator
 * app codes, the failure ladder, the brute-force floor and the bot challenge
 * provider. Each says what it is, links its docs and is marked as fixed.
 */

/** Where docs.qauth.dev explains a group of the realm policies. */
const docsOf = (group: string) => `https://docs.qauth.dev/reference/realm-policies/#${group}`;

/** The sign-in methods a realm may allow, in the order the screen lists them. */
const SIGN_IN_METHODS = ['password', 'passkey', 'wallet', 'upstream'] as const;

type SignInMethod = (typeof SIGN_IN_METHODS)[number];

/** A CIMD domain entry, in lower case, as the policy stores it. */
const DOMAIN =
  /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?![0-9]+$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** A scope dynamic registration may grant: printable, no space, quote or backslash, never `qauth:`. */
const OPEN_SCOPE = /^(?![qQ][aA][uU][tT][hH]:)[\x21\x23-\x5B\x5D-\x7E]{1,255}$/;

/**
 * One value the server's code fixes, read-only: its name, its value, what it does, a docs link,
 * and the mark that no realm changes it.
 */
export function FactRow({
  fact,
  label,
  value,
  summary,
  docs,
}: {
  /** A stable name for tests and checks: `totp.digits`. */
  readonly fact: string;
  readonly label: string;
  readonly value: ReactNode;
  readonly summary: string;
  readonly docs: string;
}) {
  const { t } = useTranslator();
  const id = useId();
  return (
    <div
      role="group"
      aria-labelledby={`${id}-label`}
      aria-describedby={`${id}-summary`}
      data-fact={fact}
      className="border-border flex flex-col gap-2 border-b py-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span id={`${id}-label`} className="text-foreground text-sm font-medium">
          {label}
        </span>
        <span className="rounded-control border-border text-muted-foreground border px-2 py-0.5 text-xs font-medium">
          {t('admin.sign-in-facts.fixed')}
        </span>
      </div>
      <p className="text-foreground m-0 text-sm" data-fact-value="">
        {value}
      </p>
      <p id={`${id}-summary`} className="text-muted-foreground text-sm">
        {summary}
      </p>
      <Link
        href={docs}
        className="self-start text-sm"
        aria-label={t('ui.setting-row.docs-label', { setting: label })}
      >
        {t('ui.setting-row.docs')}
      </Link>
    </div>
  );
}

/** Whether a policy value, a list of methods, allows `method`. */
const allows = (value: unknown, method: SignInMethod) =>
  Array.isArray(value) && value.includes(method);

/**
 * What turning a method off does to the accounts that sign in with it (#1504), one line for each
 * method the realm allows today and the draft does not. It appears with the change, before the
 * review, and stays through it: turning a method off tightens the policy, so Save asks for no
 * passkey. Nothing when the draft turns none off.
 */
function MethodsTurnedOff({ saved, draft }: { readonly saved: unknown; readonly draft: unknown }) {
  const { t } = useTranslator();
  const consequences: Record<SignInMethod, string> = {
    password: t('admin.sign-in.turned-off.password'),
    passkey: t('admin.sign-in.turned-off.passkey'),
    wallet: t('admin.sign-in.turned-off.wallet'),
    upstream: t('admin.sign-in.turned-off.upstream'),
  };
  const off = SIGN_IN_METHODS.filter((method) => allows(saved, method) && !allows(draft, method));
  // No method at all is refused under the setting itself, so it is never saved.
  if (off.length === 0 || !SIGN_IN_METHODS.some((method) => allows(draft, method))) return null;
  return (
    <Alert
      variant="warning"
      title={t('admin.sign-in.turned-off.title')}
      data-methods-turned-off={off.join(' ')}
    >
      <ul className="m-0 flex list-disc flex-col gap-1 ps-5">
        {off.map((method) => (
          <li key={method}>{consequences[method]}</li>
        ))}
      </ul>
      <p className="m-0">{t('admin.sign-in.turned-off.undo')}</p>
    </Alert>
  );
}

/**
 * What an MFA policy that requires a second factor asks of an account whose only way in is an
 * upstream provider (#1466), beside the policy from the change on. The provider's proof adds no
 * factor and an authenticator app makes none after it, so the account sets up a passkey at its next
 * sign-in; where the draft allows no passkey, it cannot finish signing in. Nothing while the draft
 * requires no second factor, or allows no upstream sign-in.
 */
function UpstreamOnlyMfa({ mfa, methods }: { readonly mfa: unknown; readonly methods: unknown }) {
  const { t } = useTranslator();
  const required = mfa === 'required' || mfa === 'required_for_admins';
  if (!required || !allows(methods, 'upstream')) return null;
  return allows(methods, 'passkey') ? (
    <Alert variant="info" data-upstream-only-mfa="passkey">
      {t('admin.sign-in.mfa-upstream.passkey')}
    </Alert>
  ) : (
    <Alert variant="warning" data-upstream-only-mfa="locked-out">
      {t('admin.sign-in.mfa-upstream.locked-out')}
    </Alert>
  );
}

/**
 * The sign-in methods screen: the methods the realm allows, passkey-first, the MFA policy and
 * the step-up window, then the passkey and authenticator app values the server fixes. The
 * server reads the policy on every sign-in step, so a save reaches the sign-ins in progress; a
 * draft that turns a method off says first whom it locks out, and one that requires a second factor
 * what it asks of an account with only an upstream identity.
 */
export function SignInScreen({ data, view }: PolicyScreenProps) {
  const { t } = useTranslator();
  const labels = {
    'signIn.methods': t('admin.sign-in.methods'),
    'signIn.passkeyFirst': t('admin.sign-in.passkey-first'),
    'signIn.mfa': t('admin.sign-in.mfa'),
    'signIn.stepUp.freshSignInSeconds': t('admin.sign-in.fresh-sign-in'),
  };
  const editor = usePolicyEditor({
    csrf: view.csrf,
    realmId: data.realm.id,
    policies: data.policies,
    labels,
    checks: {
      'signIn.methods': choicesCheck(t, SIGN_IN_METHODS),
      'signIn.stepUp.freshSignInSeconds': integerCheck(t, 60, 3_600),
    },
  });
  const relyingParty = data.facts.passkeyRelyingParty;
  const { totp } = SIGN_IN_FACTS;
  return (
    <PolicyForm
      editor={editor}
      csrf={view.csrf}
      reviewHeading={t('admin.realm-settings.review-heading')}
      savedText={t('admin.realm-settings.saved')}
    >
      <SettingsSection
        heading={t('admin.sign-in.methods-section')}
        body={t('admin.sign-in.methods-body')}
      >
        <RealmSettingRow
          path="signIn.methods"
          label={labels['signIn.methods']}
          value={editor.saved('signIn.methods')}
          error={editor.errorOf('signIn.methods')}
          control={(field) => (
            <ChoicesControl
              field={field}
              legend={labels['signIn.methods']}
              value={editor.value('signIn.methods')}
              onChange={(value) => editor.set('signIn.methods', value)}
              options={[
                { value: 'password', label: t('admin.sign-in.method.password') },
                { value: 'passkey', label: t('admin.sign-in.method.passkey') },
                { value: 'wallet', label: t('admin.sign-in.method.wallet') },
                { value: 'upstream', label: t('admin.sign-in.method.upstream') },
              ]}
            />
          )}
        />
        <MethodsTurnedOff
          saved={editor.saved('signIn.methods')}
          draft={editor.value('signIn.methods')}
        />
        <RealmSettingRow
          path="signIn.passkeyFirst"
          label={labels['signIn.passkeyFirst']}
          value={editor.saved('signIn.passkeyFirst')}
          control={(field) => (
            <BooleanControl
              field={field}
              value={editor.value('signIn.passkeyFirst')}
              onChange={(value) => editor.set('signIn.passkeyFirst', value)}
              text={t('admin.sign-in.passkey-first-text')}
            />
          )}
        />
      </SettingsSection>
      <SettingsSection heading={t('admin.sign-in.mfa-section')} body={t('admin.sign-in.mfa-body')}>
        <RealmSettingRow
          path="signIn.mfa"
          label={labels['signIn.mfa']}
          value={editor.saved('signIn.mfa')}
          control={(field) => (
            <SelectControl
              field={field}
              value={editor.value('signIn.mfa')}
              onChange={(value) => editor.set('signIn.mfa', value)}
              options={[
                { value: 'off', label: t('admin.sign-in.mfa.off') },
                { value: 'optional', label: t('admin.sign-in.mfa.optional') },
                {
                  value: 'required_for_admins',
                  label: t('admin.sign-in.mfa.required-for-admins'),
                },
                { value: 'required', label: t('admin.sign-in.mfa.required') },
              ]}
            />
          )}
        />
        <UpstreamOnlyMfa
          mfa={editor.value('signIn.mfa')}
          methods={editor.value('signIn.methods')}
        />
      </SettingsSection>
      <SettingsSection
        heading={t('admin.sign-in.step-up-section')}
        body={t('admin.sign-in.step-up-body')}
      >
        <RealmSettingRow
          path="signIn.stepUp.freshSignInSeconds"
          label={labels['signIn.stepUp.freshSignInSeconds']}
          value={editor.saved('signIn.stepUp.freshSignInSeconds')}
          error={editor.errorOf('signIn.stepUp.freshSignInSeconds')}
          control={(field) => (
            <IntegerControl
              field={field}
              value={editor.value('signIn.stepUp.freshSignInSeconds')}
              onChange={(value) => editor.set('signIn.stepUp.freshSignInSeconds', value)}
              min={60}
              max={3_600}
            />
          )}
        />
      </SettingsSection>
      <SettingsSection
        heading={t('admin.sign-in.passkeys-section')}
        body={t('admin.sign-in-facts.body')}
      >
        <FactRow
          fact="passkeys.rpId"
          label={t('admin.sign-in.rp-id')}
          value={
            relyingParty?.domain === null || relyingParty === null ? (
              t('admin.sign-in.rp-id-none')
            ) : (
              <code className="font-mono wrap-anywhere">{relyingParty.domain}</code>
            )
          }
          summary={t('admin.sign-in.rp-id-summary')}
          docs={docsOf('passkeys')}
        />
        <FactRow
          fact="passkeys.rpIdLock"
          label={t('admin.sign-in.rp-id-lock')}
          value={
            relyingParty?.lockedAt === null || relyingParty === null
              ? t('admin.sign-in.rp-id-unlocked')
              : t('admin.sign-in.rp-id-locked', { at: relyingParty.lockedAt })
          }
          summary={t('admin.sign-in.rp-id-lock-summary')}
          docs={docsOf('passkeys')}
        />
        <FactRow
          fact="passkeys.userVerification"
          label={t('admin.sign-in.user-verification')}
          value={t('admin.sign-in.user-verification-required')}
          summary={t('admin.sign-in.user-verification-summary')}
          docs={docsOf('passkeys')}
        />
      </SettingsSection>
      <SettingsSection
        heading={t('admin.sign-in.totp-section')}
        body={t('admin.sign-in-facts.body')}
      >
        <FactRow
          fact="totp.algorithm"
          label={t('admin.sign-in.totp-algorithm')}
          value={<code className="font-mono">{totp.algorithm}</code>}
          summary={t('admin.sign-in.totp-algorithm-summary')}
          docs={docsOf('signin')}
        />
        <FactRow
          fact="totp.digits"
          label={t('admin.sign-in.totp-digits')}
          value={String(totp.digits)}
          summary={t('admin.sign-in.totp-digits-summary')}
          docs={docsOf('signin')}
        />
        <FactRow
          fact="totp.period"
          label={t('admin.sign-in.totp-period')}
          value={t('admin.sign-in-facts.seconds', { seconds: totp.periodSeconds })}
          summary={t('admin.sign-in.totp-period-summary', { steps: totp.toleranceSteps })}
          docs={docsOf('signin')}
        />
      </SettingsSection>
    </PolicyForm>
  );
}

/**
 * The password policy screen: the shortest password (15 by default, at least 8), the lowest
 * strength score and the breach list. No composition rule and no expiry: NIST SP 800-63B-4 asks
 * for neither, and the screen says so.
 */
export function PasswordScreen({ data, view }: PolicyScreenProps) {
  const { t } = useTranslator();
  const labels = {
    'password.minLength': t('admin.password.min-length'),
    'password.minScore': t('admin.password.min-score'),
    'password.breachListSource': t('admin.password.breach-list'),
  };
  const editor = usePolicyEditor({
    csrf: view.csrf,
    realmId: data.realm.id,
    policies: data.policies,
    labels,
    checks: {
      'password.minLength': integerCheck(t, 8, 64),
      'password.minScore': integerCheck(t, 0, 4),
    },
  });
  return (
    <PolicyForm
      editor={editor}
      csrf={view.csrf}
      reviewHeading={t('admin.realm-settings.review-heading')}
      savedText={t('admin.realm-settings.saved')}
    >
      <SettingsSection
        heading={t('admin.password.section')}
        body={
          <>
            <p>{t('admin.password.section-body')}</p>
            <p data-no-composition="">{t('admin.password.no-composition')}</p>
            <p data-no-expiry="">{t('admin.password.no-expiry')}</p>
          </>
        }
      >
        <RealmSettingRow
          path="password.minLength"
          label={labels['password.minLength']}
          value={editor.saved('password.minLength')}
          error={editor.errorOf('password.minLength')}
          control={(field) => (
            <IntegerControl
              field={field}
              value={editor.value('password.minLength')}
              onChange={(value) => editor.set('password.minLength', value)}
              min={8}
              max={64}
            />
          )}
        />
        <RealmSettingRow
          path="password.minScore"
          label={labels['password.minScore']}
          value={editor.saved('password.minScore')}
          error={editor.errorOf('password.minScore')}
          control={(field) => (
            <IntegerControl
              field={field}
              value={editor.value('password.minScore')}
              onChange={(value) => editor.set('password.minScore', value)}
              min={0}
              max={4}
            />
          )}
        />
        <RealmSettingRow
          path="password.breachListSource"
          label={labels['password.breachListSource']}
          value={editor.saved('password.breachListSource')}
          control={(field) => (
            <SelectControl
              field={field}
              value={editor.value('password.breachListSource')}
              onChange={(value) => editor.set('password.breachListSource', value)}
              options={[
                { value: 'off', label: t('admin.password.breach-list.off') },
                { value: 'local', label: t('admin.password.breach-list.local') },
                { value: 'k_anonymity', label: t('admin.password.breach-list.k-anonymity') },
              ]}
            />
          )}
        />
      </SettingsSection>
    </PolicyForm>
  );
}

/**
 * The brute-force screen: the realm's thresholds within the floor, and the bot challenge; then
 * what the server fixes: the floor itself, the failure ladder (a wait that grows with each wrong
 * password, never a permanent lockout) and the deployment's bot challenge provider.
 */
export function BruteForceScreen({ data, view }: PolicyScreenProps) {
  const { t } = useTranslator();
  const { bruteForceFloor: floor, ladder } = SIGN_IN_FACTS;
  const labels = {
    'bruteForce.enabled': t('admin.brute-force.enabled'),
    'bruteForce.maxAttempts': t('admin.brute-force.max-attempts'),
    'bruteForce.windowSeconds': t('admin.brute-force.window'),
    'bruteForce.lockoutSeconds': t('admin.brute-force.lockout'),
    'botChallenge.requiredAtSignUp': t('admin.brute-force.challenge-at-sign-up'),
    'botChallenge.difficulty': t('admin.brute-force.difficulty'),
  };
  const editor = usePolicyEditor({
    csrf: view.csrf,
    realmId: data.realm.id,
    policies: data.policies,
    labels,
    checks: {
      'bruteForce.maxAttempts': integerCheck(t, 1, floor.maxAttempts),
      'bruteForce.windowSeconds': integerCheck(t, floor.minWindowSeconds, 86_400),
      'bruteForce.lockoutSeconds': integerCheck(t, floor.minLockoutSeconds, 86_400),
      'botChallenge.difficulty': integerCheck(t, 1, 32),
    },
  });
  const challenge = data.facts.botChallenge;
  return (
    <PolicyForm
      editor={editor}
      csrf={view.csrf}
      reviewHeading={t('admin.realm-settings.review-heading')}
      savedText={t('admin.realm-settings.saved')}
    >
      <SettingsSection
        heading={t('admin.brute-force.section')}
        body={t('admin.brute-force.section-body')}
      >
        <RealmSettingRow
          path="bruteForce.enabled"
          label={labels['bruteForce.enabled']}
          value={editor.saved('bruteForce.enabled')}
          control={(field) => (
            <BooleanControl
              field={field}
              value={editor.value('bruteForce.enabled')}
              onChange={(value) => editor.set('bruteForce.enabled', value)}
              text={t('admin.brute-force.enabled-text')}
            />
          )}
        />
        <RealmSettingRow
          path="bruteForce.maxAttempts"
          label={labels['bruteForce.maxAttempts']}
          value={editor.saved('bruteForce.maxAttempts')}
          error={editor.errorOf('bruteForce.maxAttempts')}
          control={(field) => (
            <IntegerControl
              field={field}
              value={editor.value('bruteForce.maxAttempts')}
              onChange={(value) => editor.set('bruteForce.maxAttempts', value)}
              min={1}
              max={floor.maxAttempts}
            />
          )}
        />
        <RealmSettingRow
          path="bruteForce.windowSeconds"
          label={labels['bruteForce.windowSeconds']}
          value={editor.saved('bruteForce.windowSeconds')}
          error={editor.errorOf('bruteForce.windowSeconds')}
          control={(field) => (
            <IntegerControl
              field={field}
              value={editor.value('bruteForce.windowSeconds')}
              onChange={(value) => editor.set('bruteForce.windowSeconds', value)}
              min={floor.minWindowSeconds}
              max={86_400}
            />
          )}
        />
        <RealmSettingRow
          path="bruteForce.lockoutSeconds"
          label={labels['bruteForce.lockoutSeconds']}
          value={editor.saved('bruteForce.lockoutSeconds')}
          error={editor.errorOf('bruteForce.lockoutSeconds')}
          control={(field) => (
            <IntegerControl
              field={field}
              value={editor.value('bruteForce.lockoutSeconds')}
              onChange={(value) => editor.set('bruteForce.lockoutSeconds', value)}
              min={floor.minLockoutSeconds}
              max={86_400}
            />
          )}
        />
      </SettingsSection>
      <SettingsSection
        heading={t('admin.brute-force.challenge-section')}
        body={t('admin.brute-force.challenge-body')}
      >
        <RealmSettingRow
          path="botChallenge.requiredAtSignUp"
          label={labels['botChallenge.requiredAtSignUp']}
          value={editor.saved('botChallenge.requiredAtSignUp')}
          control={(field) => (
            <BooleanControl
              field={field}
              value={editor.value('botChallenge.requiredAtSignUp')}
              onChange={(value) => editor.set('botChallenge.requiredAtSignUp', value)}
              text={t('admin.brute-force.challenge-at-sign-up-text')}
            />
          )}
        />
        <RealmSettingRow
          path="botChallenge.difficulty"
          label={labels['botChallenge.difficulty']}
          value={editor.saved('botChallenge.difficulty')}
          error={editor.errorOf('botChallenge.difficulty')}
          control={(field) => (
            <IntegerControl
              field={field}
              value={editor.value('botChallenge.difficulty')}
              onChange={(value) => editor.set('botChallenge.difficulty', value)}
              min={1}
              max={32}
            />
          )}
        />
        <FactRow
          fact="botChallenge.provider"
          label={t('admin.brute-force.provider')}
          value={
            challenge === null
              ? t('admin.brute-force.provider-unknown')
              : challenge.provider === 'hosted'
                ? t('admin.brute-force.provider-hosted', {
                    name: challenge.hostedName ?? t('admin.brute-force.provider-unknown'),
                  })
                : t('admin.brute-force.provider-pow')
          }
          summary={t('admin.brute-force.provider-summary')}
          docs={docsOf('botchallenge')}
        />
      </SettingsSection>
      <SettingsSection
        heading={t('admin.brute-force.fixed-section')}
        body={t('admin.sign-in-facts.body')}
      >
        <FactRow
          fact="bruteForce.floor"
          label={t('admin.brute-force.floor')}
          value={t('admin.brute-force.floor-value', {
            attempts: floor.maxAttempts,
            window: floor.minWindowSeconds,
            lockout: floor.minLockoutSeconds,
          })}
          summary={t('admin.brute-force.floor-summary')}
          docs={docsOf('bruteforce')}
        />
        <FactRow
          fact="ladder"
          label={t('admin.brute-force.ladder')}
          value={t('admin.brute-force.ladder-value', {
            free: ladder.freeFailures,
            first: ladder.firstWaitSeconds,
            longest: ladder.maxWaitSeconds / 60,
          })}
          summary={t('admin.brute-force.ladder-summary', { ceiling: ladder.hardCeiling })}
          docs={docsOf('bruteforce')}
        />
      </SettingsSection>
    </PolicyForm>
  );
}

/**
 * The environment posture screen: the laxest environment profile a client of the realm may get
 * (ADR-008). Tightening it saves at once; loosening it is a security operation, with the diff,
 * the passkey and, where the realm's two-admin rule names the operation, a second admin.
 */
export function EnvironmentScreen({ data, view }: PolicyScreenProps) {
  const { t } = useTranslator();
  const labels = { 'posture.maxEnvironmentLaxity': t('admin.environment.ceiling') };
  const editor = usePolicyEditor({
    csrf: view.csrf,
    realmId: data.realm.id,
    policies: data.policies,
    labels,
  });
  return (
    <PolicyForm
      editor={editor}
      csrf={view.csrf}
      reviewHeading={t('admin.realm-settings.review-heading')}
      savedText={t('admin.realm-settings.saved')}
    >
      <SettingsSection
        heading={t('admin.environment.section')}
        body={t('admin.environment.section-body')}
      >
        <RealmSettingRow
          path="posture.maxEnvironmentLaxity"
          label={labels['posture.maxEnvironmentLaxity']}
          value={editor.saved('posture.maxEnvironmentLaxity')}
          control={(field) => (
            <SelectControl
              field={field}
              value={editor.value('posture.maxEnvironmentLaxity')}
              onChange={(value) => editor.set('posture.maxEnvironmentLaxity', value)}
              options={[
                { value: 'production', label: t('admin.environment.production') },
                { value: 'staging', label: t('admin.environment.staging') },
                { value: 'development', label: t('admin.environment.development') },
              ]}
            />
          )}
        />
      </SettingsSection>
    </PolicyForm>
  );
}

/**
 * The self-registration screen: whether clients may register themselves (RFC 7591), the scopes
 * such a client may hold, and the CIMD policy: whether a URL may be a client_id, which hosts it
 * may name, and which it never may. Every value is saved on the realm, never in the deployment's
 * environment, which only seeds a new realm.
 */
export function SelfRegistrationScreen({ data, view }: PolicyScreenProps) {
  const { t } = useTranslator();
  const labels = {
    'registration.dynamicRegistrationEnabled': t('admin.self-registration.enabled'),
    'registration.dynamicRegistrationAllowedScopes': t('admin.self-registration.scopes'),
    'registration.cimd.enabled': t('admin.self-registration.cimd-enabled'),
    'registration.cimd.trustPolicy': t('admin.self-registration.trust-policy'),
    'registration.cimd.trustedDomains': t('admin.self-registration.trusted-domains'),
    'registration.cimd.deniedDomains': t('admin.self-registration.denied-domains'),
  };
  const editor = usePolicyEditor({
    csrf: view.csrf,
    realmId: data.realm.id,
    policies: data.policies,
    labels,
    checks: {
      'registration.dynamicRegistrationAllowedScopes': linesCheck(t, OPEN_SCOPE, 100),
      'registration.cimd.trustedDomains': linesCheck(t, DOMAIN, 100),
      'registration.cimd.deniedDomains': linesCheck(t, DOMAIN, 100),
    },
  });
  const lowerCase = (line: string) => line.toLowerCase();
  return (
    <PolicyForm
      editor={editor}
      csrf={view.csrf}
      reviewHeading={t('admin.realm-settings.review-heading')}
      savedText={t('admin.realm-settings.saved')}
    >
      <SettingsSection
        heading={t('admin.self-registration.dcr-section')}
        body={t('admin.self-registration.dcr-body')}
      >
        <RealmSettingRow
          path="registration.dynamicRegistrationEnabled"
          label={labels['registration.dynamicRegistrationEnabled']}
          value={editor.saved('registration.dynamicRegistrationEnabled')}
          control={(field) => (
            <BooleanControl
              field={field}
              value={editor.value('registration.dynamicRegistrationEnabled')}
              onChange={(value) => editor.set('registration.dynamicRegistrationEnabled', value)}
              text={t('admin.self-registration.enabled-text')}
            />
          )}
        />
        <RealmSettingRow
          path="registration.dynamicRegistrationAllowedScopes"
          label={labels['registration.dynamicRegistrationAllowedScopes']}
          value={editor.saved('registration.dynamicRegistrationAllowedScopes')}
          error={editor.errorOf('registration.dynamicRegistrationAllowedScopes')}
          control={(field) => (
            <LinesControl
              field={field}
              value={editor.value('registration.dynamicRegistrationAllowedScopes')}
              onChange={(value) =>
                editor.set('registration.dynamicRegistrationAllowedScopes', value)
              }
            />
          )}
        />
      </SettingsSection>
      <SettingsSection
        heading={t('admin.self-registration.cimd-section')}
        body={t('admin.self-registration.cimd-body')}
      >
        <RealmSettingRow
          path="registration.cimd.enabled"
          label={labels['registration.cimd.enabled']}
          value={editor.saved('registration.cimd.enabled')}
          control={(field) => (
            <BooleanControl
              field={field}
              value={editor.value('registration.cimd.enabled')}
              onChange={(value) => editor.set('registration.cimd.enabled', value)}
              text={t('admin.self-registration.cimd-enabled-text')}
            />
          )}
        />
        <RealmSettingRow
          path="registration.cimd.trustPolicy"
          label={labels['registration.cimd.trustPolicy']}
          value={editor.saved('registration.cimd.trustPolicy')}
          control={(field) => (
            <SelectControl
              field={field}
              value={editor.value('registration.cimd.trustPolicy')}
              onChange={(value) => editor.set('registration.cimd.trustPolicy', value)}
              options={[
                {
                  value: 'accept-any-https',
                  label: t('admin.self-registration.trust-policy.any'),
                },
                { value: 'allowlist', label: t('admin.self-registration.trust-policy.allowlist') },
              ]}
            />
          )}
        />
        <RealmSettingRow
          path="registration.cimd.trustedDomains"
          label={labels['registration.cimd.trustedDomains']}
          value={editor.saved('registration.cimd.trustedDomains')}
          error={editor.errorOf('registration.cimd.trustedDomains')}
          control={(field) => (
            <LinesControl
              field={field}
              value={editor.value('registration.cimd.trustedDomains')}
              onChange={(value) => editor.set('registration.cimd.trustedDomains', value)}
              normalise={lowerCase}
            />
          )}
        />
        <RealmSettingRow
          path="registration.cimd.deniedDomains"
          label={labels['registration.cimd.deniedDomains']}
          value={editor.saved('registration.cimd.deniedDomains')}
          error={editor.errorOf('registration.cimd.deniedDomains')}
          control={(field) => (
            <LinesControl
              field={field}
              value={editor.value('registration.cimd.deniedDomains')}
              onChange={(value) => editor.set('registration.cimd.deniedDomains', value)}
              normalise={lowerCase}
            />
          )}
        />
      </SettingsSection>
    </PolicyForm>
  );
}

/**
 * The resource server screen (#705): whether a resource server a developer registers through the
 * developer API waits for an admin to approve it before any token names it. Turning it on saves
 * at once; turning it off is a security operation, with the diff, the passkey and, where the
 * realm's two-admin rule names the operation, a second admin. An operator's own registrations,
 * through the admin API or the realm file, are in force at once either way.
 */
export function ResourceServersSettingsScreen({ data, view }: PolicyScreenProps) {
  const { t } = useTranslator();
  const labels = {
    'resourceServers.approvalRequired': t('admin.resource-server-settings.approval'),
  };
  const editor = usePolicyEditor({
    csrf: view.csrf,
    realmId: data.realm.id,
    policies: data.policies,
    labels,
  });
  return (
    <PolicyForm
      editor={editor}
      csrf={view.csrf}
      reviewHeading={t('admin.realm-settings.review-heading')}
      savedText={t('admin.realm-settings.saved')}
    >
      <SettingsSection
        heading={t('admin.resource-server-settings.section')}
        body={t('admin.resource-server-settings.section-body')}
      >
        <RealmSettingRow
          path="resourceServers.approvalRequired"
          label={labels['resourceServers.approvalRequired']}
          value={editor.saved('resourceServers.approvalRequired')}
          control={(field) => (
            <BooleanControl
              field={field}
              value={editor.value('resourceServers.approvalRequired')}
              onChange={(value) => editor.set('resourceServers.approvalRequired', value)}
              text={t('admin.resource-server-settings.approval-text')}
            />
          )}
        />
      </SettingsSection>
    </PolicyForm>
  );
}
