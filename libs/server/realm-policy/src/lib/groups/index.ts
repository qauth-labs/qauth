import {
  ACCOUNT_CONSOLE_URL_MAX_LENGTH,
  ACCOUNTS_POLICY_GROUP,
  isAccountConsoleUrl,
} from './accounts';
import {
  ADMIN_POLICY_GROUP,
  WORKLOAD_SUBJECT_PATTERN,
  type WorkloadIssuer,
} from './admin';
import { BOT_CHALLENGE_POLICY_GROUP } from './bot-challenge';
import {
  BRAND_COLOR_PATTERN,
  BRAND_MIN_CONTRAST,
  BRAND_POLICY_GROUP,
  BRAND_STRINGS_MAX_LOCALES,
  brandContrastRatio,
  POLICY_LOCALE_TAG,
} from './brand';
import { BRUTE_FORCE_POLICY_GROUP } from './brute-force';
import {
  CEREMONY_APP_PAGE_MAX_LENGTH,
  CEREMONY_APP_PAGE_PATTERN,
  CEREMONY_APP_POLICY_GROUP,
} from './ceremony-app';
import {
  LOCALIZATION_POLICY_GROUP,
  OVERRIDE_KEY_MAX_LENGTH,
  OVERRIDE_KEY_PATTERN,
  OVERRIDE_MAX_LOCALES,
  OVERRIDE_MAX_MESSAGES,
  OVERRIDE_MAX_TOTAL_LENGTH,
  OVERRIDE_TEXT_MAX_LENGTH,
  PROTECTED_OVERRIDE_MESSAGES,
} from './localization';
import {
  createMailTransportRule,
  MAIL_POLICY_GROUP,
  mailTransportGaps,
  mailTransportIssues,
  type MailTransportRuleOptions,
  normalizeSmtpHost,
  smtpHostRefusal,
} from './mail';
import { NOTICES_POLICY_GROUP } from './notices';
import { PASSKEYS_POLICY_GROUP } from './passkeys';
import { PASSWORD_POLICY_GROUP } from './password';
import { POSTURE_POLICY_GROUP } from './posture';
import { REGISTRATION_POLICY_GROUP } from './registration';
import { RESOURCE_SERVERS_POLICY_GROUP } from './resource-servers';
import { RETENTION_POLICY_GROUP } from './retention';
import { SESSIONS_POLICY_GROUP } from './sessions';
import {
  operatorRealmPasskeyIssues,
  SIGN_IN_METHODS,
  SIGN_IN_MFA_MODES,
  SIGN_IN_POLICY_GROUP,
  type SignInMethod,
  type SignInMfaMode,
  STEP_UP_FRESH_SIGN_IN_DEFAULT_SECONDS,
  STEP_UP_FRESH_SIGN_IN_MAX_SECONDS,
  STEP_UP_FRESH_SIGN_IN_MIN_SECONDS,
} from './sign-in';
import { TOKENS_POLICY_GROUP } from './tokens';
import {
  USER_PROFILE_FIELD_SCHEMA,
  USER_PROFILE_POLICY_GROUP,
} from './user-profile';

export type {
  MailTransportRuleOptions,
  SignInMethod,
  SignInMfaMode,
  WorkloadIssuer,
};
export {
  ACCOUNT_CONSOLE_URL_MAX_LENGTH,
  ACCOUNTS_POLICY_GROUP,
  ADMIN_POLICY_GROUP,
  BOT_CHALLENGE_POLICY_GROUP,
  BRAND_COLOR_PATTERN,
  BRAND_MIN_CONTRAST,
  BRAND_POLICY_GROUP,
  BRAND_STRINGS_MAX_LOCALES,
  brandContrastRatio,
  BRUTE_FORCE_POLICY_GROUP,
  CEREMONY_APP_PAGE_MAX_LENGTH,
  CEREMONY_APP_PAGE_PATTERN,
  CEREMONY_APP_POLICY_GROUP,
  createMailTransportRule,
  isAccountConsoleUrl,
  LOCALIZATION_POLICY_GROUP,
  MAIL_POLICY_GROUP,
  mailTransportGaps,
  mailTransportIssues,
  normalizeSmtpHost,
  NOTICES_POLICY_GROUP,
  operatorRealmPasskeyIssues,
  OVERRIDE_KEY_MAX_LENGTH,
  OVERRIDE_KEY_PATTERN,
  OVERRIDE_MAX_LOCALES,
  OVERRIDE_MAX_MESSAGES,
  OVERRIDE_MAX_TOTAL_LENGTH,
  OVERRIDE_TEXT_MAX_LENGTH,
  PASSKEYS_POLICY_GROUP,
  PASSWORD_POLICY_GROUP,
  POLICY_LOCALE_TAG,
  POSTURE_POLICY_GROUP,
  PROTECTED_OVERRIDE_MESSAGES,
  REGISTRATION_POLICY_GROUP,
  RESOURCE_SERVERS_POLICY_GROUP,
  RETENTION_POLICY_GROUP,
  SESSIONS_POLICY_GROUP,
  SIGN_IN_METHODS,
  SIGN_IN_MFA_MODES,
  SIGN_IN_POLICY_GROUP,
  smtpHostRefusal,
  STEP_UP_FRESH_SIGN_IN_DEFAULT_SECONDS,
  STEP_UP_FRESH_SIGN_IN_MAX_SECONDS,
  STEP_UP_FRESH_SIGN_IN_MIN_SECONDS,
  TOKENS_POLICY_GROUP,
  USER_PROFILE_FIELD_SCHEMA,
  USER_PROFILE_POLICY_GROUP,
  WORKLOAD_SUBJECT_PATTERN,
};

/**
 * The groups this library defines (#514), by name, in the order they are
 * registered and listed. Other areas register theirs on the same registry
 * (upstream providers).
 */
export const BUILT_IN_POLICY_GROUPS = Object.freeze({
  tokens: TOKENS_POLICY_GROUP,
  sessions: SESSIONS_POLICY_GROUP,
  accounts: ACCOUNTS_POLICY_GROUP,
  signIn: SIGN_IN_POLICY_GROUP,
  password: PASSWORD_POLICY_GROUP,
  bruteForce: BRUTE_FORCE_POLICY_GROUP,
  botChallenge: BOT_CHALLENGE_POLICY_GROUP,
  passkeys: PASSKEYS_POLICY_GROUP,
  ceremonyApp: CEREMONY_APP_POLICY_GROUP,
  registration: REGISTRATION_POLICY_GROUP,
  resourceServers: RESOURCE_SERVERS_POLICY_GROUP,
  mail: MAIL_POLICY_GROUP,
  notices: NOTICES_POLICY_GROUP,
  posture: POSTURE_POLICY_GROUP,
  retention: RETENTION_POLICY_GROUP,
  brand: BRAND_POLICY_GROUP,
  localization: LOCALIZATION_POLICY_GROUP,
  userProfile: USER_PROFILE_POLICY_GROUP,
  admin: ADMIN_POLICY_GROUP,
} as const);
