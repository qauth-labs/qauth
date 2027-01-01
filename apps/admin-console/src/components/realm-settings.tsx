import { Text } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { useCallback, useId, useState } from 'react';

import type { ConsoleView } from '../server/console-data';
import type { RealmPoliciesView } from '../server/realm-settings';
import {
  BooleanControl,
  consoleOriginCheck,
  FIELD_CLASS,
  integerCheck,
  IntegerControl,
  NullableIntegerControl,
  POLICY_UPDATE,
  type PolicyCheck,
  PolicyForm,
  type PreparePatch,
  SelectControl,
  SettingsSection,
  TextControl,
  usePolicyEditor,
} from './realm-policy';
import { RealmSettingRow } from './settings';
import { runSecurityOperation } from './step-up';

/**
 * THE LOGIN, SESSIONS AND TOKENS, EVENT RETENTION AND EMAIL SCREENS (#695,
 * ADR-020 §5): each edits some of the realm's policies with the editor of
 * `realm-policy.tsx`, every setting with its explanation, docs link and
 * default mark (`RealmSettingRow`). What a change needs is the admin API
 * preview's word: a change that tightens a setting is a write and saves at
 * once; one that loosens it, any change of the realm's mail, and shortening
 * the event retention are security operations, which the admin's passkey
 * approves first.
 */

/** The realm's policies, as the screens are given them. */
export type ShownPolicies = Extract<
  RealmPoliciesView,
  { readonly kind: 'shown' }
>;

export interface PolicyScreenProps {
  readonly data: ShownPolicies;
  readonly view: ConsoleView;
}

/** The longest session lifetime a screen takes: the server sets none, 2^31 − 1 seconds keeps it sane. */
const MAX_SESSION_SECONDS = 2_147_483_647;

/**
 * The login screen: whether people may sign up, whether an account must be verified first, whether
 * people may delete their own account, and the security notices a realm may switch off (#693). The
 * other notices have no setting: the server sends them whatever a realm says.
 */
export function LoginScreen({ data, view }: PolicyScreenProps) {
  const { t } = useTranslator();
  const labels = {
    'accounts.allowSignUp': t('admin.login.allow-sign-up'),
    'accounts.requireVerifiedAccount': t('admin.login.require-verified'),
    'accounts.allowSelfDeletion': t('admin.login.allow-self-deletion'),
    'notices.newDevice': t('admin.login.notice-new-device'),
    'notices.newAgentGrant': t('admin.login.notice-new-agent-grant'),
    'notices.recoveryCodesFailed': t(
      'admin.login.notice-recovery-codes-failed'
    ),
    'accounts.consoleUrl': t('admin.login.console-url'),
  };
  const editor = usePolicyEditor({
    csrf: view.csrf,
    realmId: data.realm.id,
    policies: data.policies,
    labels,
    checks: { 'accounts.consoleUrl': consoleOriginCheck(t) },
  });
  return (
    <PolicyForm
      editor={editor}
      csrf={view.csrf}
      reviewHeading={t('admin.realm-settings.review-heading')}
      savedText={t('admin.realm-settings.saved')}
    >
      <SettingsSection
        heading={t('admin.login.section')}
        body={t('admin.login.section-body')}
      >
        <RealmSettingRow
          path="accounts.allowSignUp"
          label={labels['accounts.allowSignUp']}
          value={editor.saved('accounts.allowSignUp')}
          control={(field) => (
            <BooleanControl
              field={field}
              value={editor.value('accounts.allowSignUp')}
              onChange={(value) => editor.set('accounts.allowSignUp', value)}
              text={t('admin.login.allow-sign-up-text')}
            />
          )}
        />
        <RealmSettingRow
          path="accounts.requireVerifiedAccount"
          label={labels['accounts.requireVerifiedAccount']}
          value={editor.saved('accounts.requireVerifiedAccount')}
          control={(field) => (
            <BooleanControl
              field={field}
              value={editor.value('accounts.requireVerifiedAccount')}
              onChange={(value) =>
                editor.set('accounts.requireVerifiedAccount', value)
              }
              text={t('admin.login.require-verified-text')}
            />
          )}
        />
      </SettingsSection>
      <SettingsSection
        heading={t('admin.login.deletion-section')}
        body={t('admin.login.deletion-section-body')}
      >
        <RealmSettingRow
          path="accounts.allowSelfDeletion"
          label={labels['accounts.allowSelfDeletion']}
          value={editor.saved('accounts.allowSelfDeletion')}
          control={(field) => (
            <BooleanControl
              field={field}
              value={editor.value('accounts.allowSelfDeletion')}
              onChange={(value) =>
                editor.set('accounts.allowSelfDeletion', value)
              }
              text={t('admin.login.allow-self-deletion-text')}
            />
          )}
        />
      </SettingsSection>
      <SettingsSection
        heading={t('admin.login.notices-section')}
        body={t('admin.login.notices-section-body')}
      >
        <RealmSettingRow
          path="notices.newDevice"
          label={labels['notices.newDevice']}
          value={editor.saved('notices.newDevice')}
          control={(field) => (
            <BooleanControl
              field={field}
              value={editor.value('notices.newDevice')}
              onChange={(value) => editor.set('notices.newDevice', value)}
              text={t('admin.login.notice-new-device-text')}
            />
          )}
        />
        <RealmSettingRow
          path="notices.newAgentGrant"
          label={labels['notices.newAgentGrant']}
          value={editor.saved('notices.newAgentGrant')}
          control={(field) => (
            <BooleanControl
              field={field}
              value={editor.value('notices.newAgentGrant')}
              onChange={(value) => editor.set('notices.newAgentGrant', value)}
              text={t('admin.login.notice-new-agent-grant-text')}
            />
          )}
        />
        <RealmSettingRow
          path="notices.recoveryCodesFailed"
          label={labels['notices.recoveryCodesFailed']}
          value={editor.saved('notices.recoveryCodesFailed')}
          control={(field) => (
            <BooleanControl
              field={field}
              value={editor.value('notices.recoveryCodesFailed')}
              onChange={(value) =>
                editor.set('notices.recoveryCodesFailed', value)
              }
              text={t('admin.login.notice-recovery-codes-failed-text')}
            />
          )}
        />
        <RealmSettingRow
          path="accounts.consoleUrl"
          label={labels['accounts.consoleUrl']}
          value={editor.saved('accounts.consoleUrl')}
          error={editor.errorOf('accounts.consoleUrl')}
          control={(field) => (
            <TextControl
              field={field}
              type="url"
              nullable
              value={editor.value('accounts.consoleUrl')}
              onChange={(value) => editor.set('accounts.consoleUrl', value)}
            />
          )}
        />
      </SettingsSection>
    </PolicyForm>
  );
}

/**
 * The sessions and tokens screen: how long a browser session lasts, in all and unused, and how
 * long each kind of token is valid. Refresh-token rotation is no setting: it is always on, and the
 * screen says so.
 */
export function SessionsScreen({ data, view }: PolicyScreenProps) {
  const { t } = useTranslator();
  const labels = {
    'sessions.maxLifespanSeconds': t('admin.sessions.max-lifespan'),
    'sessions.idleTimeoutSeconds': t('admin.sessions.idle-timeout'),
    'tokens.accessTokenLifespanSeconds': t('admin.sessions.access-token'),
    'tokens.developmentAccessTokenLifespanSeconds': t(
      'admin.sessions.development-access-token'
    ),
    'tokens.refreshTokenLifespanSeconds': t('admin.sessions.refresh-token'),
    'tokens.adminAccessTokenLifespanSeconds': t(
      'admin.sessions.admin-access-token'
    ),
  };
  const editor = usePolicyEditor({
    csrf: view.csrf,
    realmId: data.realm.id,
    policies: data.policies,
    labels,
    checks: {
      'sessions.maxLifespanSeconds': integerCheck(
        t,
        1,
        MAX_SESSION_SECONDS,
        true
      ),
      'sessions.idleTimeoutSeconds': integerCheck(
        t,
        1,
        MAX_SESSION_SECONDS,
        true
      ),
      'tokens.accessTokenLifespanSeconds': integerCheck(t, 1, 86_400),
      'tokens.developmentAccessTokenLifespanSeconds': integerCheck(
        t,
        1,
        86_400
      ),
      'tokens.refreshTokenLifespanSeconds': integerCheck(t, 1, 7_776_000),
      'tokens.adminAccessTokenLifespanSeconds': integerCheck(t, 1, 900),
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
        heading={t('admin.sessions.sessions-section')}
        body={t('admin.sessions.sessions-body')}
      >
        <RealmSettingRow
          path="sessions.maxLifespanSeconds"
          label={labels['sessions.maxLifespanSeconds']}
          value={editor.saved('sessions.maxLifespanSeconds')}
          error={editor.errorOf('sessions.maxLifespanSeconds')}
          control={(field) => (
            <NullableIntegerControl
              field={field}
              value={editor.value('sessions.maxLifespanSeconds')}
              onChange={(value) =>
                editor.set('sessions.maxLifespanSeconds', value)
              }
              min={1}
              max={MAX_SESSION_SECONDS}
              noneLabel={t('admin.sessions.max-lifespan-none')}
              fallback={86_400}
            />
          )}
        />
        <RealmSettingRow
          path="sessions.idleTimeoutSeconds"
          label={labels['sessions.idleTimeoutSeconds']}
          value={editor.saved('sessions.idleTimeoutSeconds')}
          error={editor.errorOf('sessions.idleTimeoutSeconds')}
          control={(field) => (
            <NullableIntegerControl
              field={field}
              value={editor.value('sessions.idleTimeoutSeconds')}
              onChange={(value) =>
                editor.set('sessions.idleTimeoutSeconds', value)
              }
              min={1}
              max={MAX_SESSION_SECONDS}
              noneLabel={t('admin.sessions.idle-timeout-none')}
              fallback={1_800}
            />
          )}
        />
      </SettingsSection>
      <SettingsSection
        heading={t('admin.sessions.tokens-section')}
        body={<p data-rotation="always">{t('admin.sessions.rotation')}</p>}
      >
        <RealmSettingRow
          path="tokens.accessTokenLifespanSeconds"
          label={labels['tokens.accessTokenLifespanSeconds']}
          value={editor.saved('tokens.accessTokenLifespanSeconds')}
          error={editor.errorOf('tokens.accessTokenLifespanSeconds')}
          control={(field) => (
            <IntegerControl
              field={field}
              value={editor.value('tokens.accessTokenLifespanSeconds')}
              onChange={(value) =>
                editor.set('tokens.accessTokenLifespanSeconds', value)
              }
              min={1}
              max={86_400}
            />
          )}
        />
        <RealmSettingRow
          path="tokens.developmentAccessTokenLifespanSeconds"
          label={labels['tokens.developmentAccessTokenLifespanSeconds']}
          value={editor.saved('tokens.developmentAccessTokenLifespanSeconds')}
          error={editor.errorOf('tokens.developmentAccessTokenLifespanSeconds')}
          control={(field) => (
            <IntegerControl
              field={field}
              value={editor.value(
                'tokens.developmentAccessTokenLifespanSeconds'
              )}
              onChange={(value) =>
                editor.set(
                  'tokens.developmentAccessTokenLifespanSeconds',
                  value
                )
              }
              min={1}
              max={86_400}
            />
          )}
        />
        <RealmSettingRow
          path="tokens.refreshTokenLifespanSeconds"
          label={labels['tokens.refreshTokenLifespanSeconds']}
          value={editor.saved('tokens.refreshTokenLifespanSeconds')}
          error={editor.errorOf('tokens.refreshTokenLifespanSeconds')}
          control={(field) => (
            <IntegerControl
              field={field}
              value={editor.value('tokens.refreshTokenLifespanSeconds')}
              onChange={(value) =>
                editor.set('tokens.refreshTokenLifespanSeconds', value)
              }
              min={1}
              max={7_776_000}
            />
          )}
        />
        <RealmSettingRow
          path="tokens.adminAccessTokenLifespanSeconds"
          label={labels['tokens.adminAccessTokenLifespanSeconds']}
          value={editor.saved('tokens.adminAccessTokenLifespanSeconds')}
          error={editor.errorOf('tokens.adminAccessTokenLifespanSeconds')}
          control={(field) => (
            <IntegerControl
              field={field}
              value={editor.value('tokens.adminAccessTokenLifespanSeconds')}
              onChange={(value) =>
                editor.set('tokens.adminAccessTokenLifespanSeconds', value)
              }
              min={1}
              max={900}
            />
          )}
        />
      </SettingsSection>
    </PolicyForm>
  );
}

/** The event retention screen: how many days the realm keeps its user and its admin events. */
export function RetentionScreen({ data, view }: PolicyScreenProps) {
  const { t } = useTranslator();
  const labels = {
    'retention.userEventDays': t('admin.retention.user-events'),
    'retention.adminEventDays': t('admin.retention.admin-events'),
  };
  const editor = usePolicyEditor({
    csrf: view.csrf,
    realmId: data.realm.id,
    policies: data.policies,
    labels,
    checks: {
      'retention.userEventDays': integerCheck(t, 1, 36_500),
      'retention.adminEventDays': integerCheck(t, 90, 36_500),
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
        heading={t('admin.retention.section')}
        body={t('admin.retention.section-body')}
      >
        <RealmSettingRow
          path="retention.userEventDays"
          label={labels['retention.userEventDays']}
          value={editor.saved('retention.userEventDays')}
          error={editor.errorOf('retention.userEventDays')}
          control={(field) => (
            <IntegerControl
              field={field}
              value={editor.value('retention.userEventDays')}
              onChange={(value) => editor.set('retention.userEventDays', value)}
              min={1}
              max={36_500}
            />
          )}
        />
        <RealmSettingRow
          path="retention.adminEventDays"
          label={labels['retention.adminEventDays']}
          value={editor.saved('retention.adminEventDays')}
          error={editor.errorOf('retention.adminEventDays')}
          control={(field) => (
            <IntegerControl
              field={field}
              value={editor.value('retention.adminEventDays')}
              onChange={(value) =>
                editor.set('retention.adminEventDays', value)
              }
              min={90}
              max={36_500}
            />
          )}
        />
      </SettingsSection>
    </PolicyForm>
  );
}

/** One line of text, with no line break, of `min` to `max` characters, or `null` when `nullable`. */
function lineCheck(
  t: Translator['t'],
  min: number,
  max: number,
  nullable = false
): PolicyCheck {
  return (value) => {
    if (nullable && value === null) return undefined;
    if (
      typeof value === 'string' &&
      value.length >= min &&
      value.length <= max &&
      !/[\r\n]/.test(value)
    ) {
      return undefined;
    }
    return t('admin.realm-settings.line', { max });
  };
}

/** An email address, or `null`. */
function addressCheck(t: Translator['t']): PolicyCheck {
  return (value) =>
    value === null ||
    (typeof value === 'string' &&
      value.length <= 254 &&
      /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value))
      ? undefined
      : t('admin.email.address-invalid');
}

/** What the screen does with the SMTP password: keep it, set a new one, or clear it. */
type PasswordChange =
  | { readonly kind: 'keep' }
  | { readonly kind: 'set'; readonly value: string }
  | { readonly kind: 'clear' };

/** The member of `realms.policies.update` the SMTP password is sealed for. */
export const SMTP_PASSWORD_MEMBER = '/mail/smtp/password';

/**
 * The email screen: the realm mail's transport, sender and SMTP server. Every change of it is a
 * security operation: the diff, then the admin's passkey. The SMTP password is write-only: the
 * screen shows whether one is set, never its value, and a new one is sealed for this operation
 * first (`secrets.seal`), so the request carries only the sealed value.
 */
export function EmailScreen({ data, view }: PolicyScreenProps) {
  const { t } = useTranslator();
  const realmId = data.realm.id;
  const clearId = useId();
  const [password, setPassword] = useState<PasswordChange>({ kind: 'keep' });
  const labels = {
    'mail.provider': t('admin.email.provider'),
    'mail.fromAddress': t('admin.email.from-address'),
    'mail.fromName': t('admin.email.from-name'),
    'mail.smtp.host': t('admin.email.smtp-host'),
    'mail.smtp.port': t('admin.email.smtp-port'),
    'mail.smtp.secure': t('admin.email.smtp-secure'),
    'mail.smtp.user': t('admin.email.smtp-user'),
    'mail.smtp.password': t('admin.email.smtp-password'),
  };
  const onSaved = useCallback(() => setPassword({ kind: 'keep' }), []);
  const editor = usePolicyEditor({
    csrf: view.csrf,
    realmId,
    policies: data.policies,
    labels,
    checks: {
      'mail.fromAddress': addressCheck(t),
      'mail.fromName': lineCheck(t, 1, 100),
      'mail.smtp.host': lineCheck(t, 1, 253, true),
      'mail.smtp.port': integerCheck(t, 1, 65_535, true),
      'mail.smtp.user': lineCheck(t, 1, 255, true),
    },
    onSaved,
  });
  const passwordSet = editor.saved('mail.smtp.passwordSet') === true;
  const passwordError =
    password.kind === 'set' && password.value.length > 1024
      ? t('admin.realm-settings.line', { max: 1024 })
      : undefined;

  const passwordPatch: PreparePatch = async () => {
    if (password.kind === 'keep') return {};
    if (password.kind === 'clear') {
      return { mail: { smtp: { password: null } } };
    }
    // The password is sealed for this member of this operation in this realm: the policy update,
    // its approval and its log carry the sealed value, never the password.
    let result;
    try {
      result = await runSecurityOperation(
        {
          operation: 'secrets.seal',
          request: {
            path: { realmId },
            body: {
              operation: POLICY_UPDATE,
              member: SMTP_PASSWORD_MEMBER,
              value: password.value,
            },
          },
        },
        {
          csrf: view.csrf,
          returnTo: `${window.location.pathname}${window.location.search}`,
        }
      );
    } catch {
      editor.fail(t('admin.step-up.lost'));
      return null;
    }
    const sealed = (result.kind === 'done' ? result.data : null) as {
      readonly sealed?: unknown;
    } | null;
    if (typeof sealed?.sealed !== 'string') {
      editor.fail(
        result.kind === 'refused'
          ? t('admin.step-up.refused', { errorCode: result.code })
          : result.kind === 'signedOut'
            ? t('admin.step-up.signed-out')
            : t('admin.email.seal-failed')
      );
      return null;
    }
    // With it goes the server the page shows, for which it was typed. Where another admin changed
    // that server since the page loaded, the preview names the change, and nothing is reviewed:
    // the password would go to a server the review does not show.
    return {
      mail: {
        smtp: {
          host: editor.value('mail.smtp.host'),
          port: editor.value('mail.smtp.port'),
          secure: editor.value('mail.smtp.secure'),
          user: editor.value('mail.smtp.user'),
          password: { sealed: sealed.sealed },
        },
      },
    };
  };

  return (
    <PolicyForm
      editor={editor}
      csrf={view.csrf}
      reviewHeading={t('admin.realm-settings.review-heading')}
      savedText={t('admin.realm-settings.saved')}
      pending={password.kind !== 'keep' && passwordError === undefined}
      prepare={passwordPatch}
      onReset={() => setPassword({ kind: 'keep' })}
    >
      <Text data-security="every-change">{t('admin.email.security')}</Text>
      <SettingsSection heading={t('admin.email.sender-section')}>
        <RealmSettingRow
          path="mail.provider"
          label={labels['mail.provider']}
          value={editor.saved('mail.provider')}
          control={(field) => (
            <SelectControl
              field={field}
              value={editor.value('mail.provider')}
              onChange={(value) => editor.set('mail.provider', value)}
              options={[
                { value: 'mock', label: t('admin.email.provider.mock') },
                { value: 'resend', label: t('admin.email.provider.resend') },
                { value: 'smtp', label: t('admin.email.provider.smtp') },
              ]}
            />
          )}
        />
        <RealmSettingRow
          path="mail.fromAddress"
          label={labels['mail.fromAddress']}
          value={editor.saved('mail.fromAddress')}
          error={editor.errorOf('mail.fromAddress')}
          control={(field) => (
            <TextControl
              field={field}
              type="email"
              nullable
              value={editor.value('mail.fromAddress')}
              onChange={(value) => editor.set('mail.fromAddress', value)}
            />
          )}
        />
        <RealmSettingRow
          path="mail.fromName"
          label={labels['mail.fromName']}
          value={editor.saved('mail.fromName')}
          error={editor.errorOf('mail.fromName')}
          control={(field) => (
            <TextControl
              field={field}
              value={editor.value('mail.fromName')}
              onChange={(value) => editor.set('mail.fromName', value ?? '')}
            />
          )}
        />
      </SettingsSection>
      <SettingsSection
        heading={t('admin.email.smtp-section')}
        body={t('admin.email.smtp-body')}
      >
        <RealmSettingRow
          path="mail.smtp.host"
          label={labels['mail.smtp.host']}
          value={editor.saved('mail.smtp.host')}
          error={editor.errorOf('mail.smtp.host')}
          control={(field) => (
            <TextControl
              field={field}
              nullable
              value={editor.value('mail.smtp.host')}
              onChange={(value) => editor.set('mail.smtp.host', value)}
            />
          )}
        />
        <RealmSettingRow
          path="mail.smtp.port"
          label={labels['mail.smtp.port']}
          value={editor.saved('mail.smtp.port')}
          error={editor.errorOf('mail.smtp.port')}
          control={(field) => (
            <NullableIntegerControl
              field={field}
              value={editor.value('mail.smtp.port')}
              onChange={(value) => editor.set('mail.smtp.port', value)}
              min={1}
              max={65_535}
              noneLabel={t('admin.email.smtp-port-none')}
              fallback={587}
            />
          )}
        />
        <RealmSettingRow
          path="mail.smtp.secure"
          label={labels['mail.smtp.secure']}
          value={editor.saved('mail.smtp.secure')}
          control={(field) => (
            <BooleanControl
              field={field}
              value={editor.value('mail.smtp.secure')}
              onChange={(value) => editor.set('mail.smtp.secure', value)}
              text={t('admin.email.smtp-secure-text')}
            />
          )}
        />
        <RealmSettingRow
          path="mail.smtp.user"
          label={labels['mail.smtp.user']}
          value={editor.saved('mail.smtp.user')}
          error={editor.errorOf('mail.smtp.user')}
          control={(field) => (
            <TextControl
              field={field}
              nullable
              autoComplete="off"
              value={editor.value('mail.smtp.user')}
              onChange={(value) => editor.set('mail.smtp.user', value)}
            />
          )}
        />
        <RealmSettingRow
          path="mail.smtp.password"
          label={labels['mail.smtp.password']}
          value={passwordSet}
          error={passwordError}
          control={(field) => (
            <div className="flex flex-col gap-2">
              <input
                {...field}
                type="password"
                autoComplete="new-password"
                placeholder={
                  passwordSet ? t('admin.email.smtp-password-keep') : undefined
                }
                disabled={password.kind === 'clear'}
                value={password.kind === 'set' ? password.value : ''}
                onChange={(event) =>
                  setPassword(
                    event.target.value === ''
                      ? { kind: 'keep' }
                      : { kind: 'set', value: event.target.value }
                  )
                }
                className={FIELD_CLASS}
              />
              {passwordSet ? (
                <div className="flex items-start gap-2">
                  <input
                    id={clearId}
                    type="checkbox"
                    checked={password.kind === 'clear'}
                    onChange={(event) =>
                      setPassword(
                        event.target.checked
                          ? { kind: 'clear' }
                          : { kind: 'keep' }
                      )
                    }
                    className="accent-primary mt-0.5 size-5 shrink-0"
                  />
                  <label htmlFor={clearId} className="text-foreground text-sm">
                    {t('admin.email.smtp-password-clear')}
                  </label>
                </div>
              ) : null}
            </div>
          )}
        />
      </SettingsSection>
    </PolicyForm>
  );
}
