import {
  MESSAGE_TEXT_MAX_LENGTH,
  MESSAGE_TEXT_PATTERN,
} from '@qauth-labs/shared-interaction-contract';
import { z } from 'zod';

import { groupDocsLink } from '../docs';
import { policyField } from '../field';
import { POLICY_LOCALE_TAG } from './brand';

/**
 * A message of the realm's pages that an override may replace: a key of
 * QAuth's catalog (`libs/ui/locales`) of the sign-in pages (`ceremony.`), the
 * account console (`account.`) or the components they share (`ui.`). The
 * admin console's and the developer portal's own text is the operator's, not
 * the realm's.
 *
 * Never a message a person judges another party by
 * ({@link PROTECTED_OVERRIDE_MESSAGES}): the consent screen, whose text says
 * who is asking, whether this service verified it, what it may do and where
 * the answer goes (ADR-019 Decision 6), the sign-out screen, which says who
 * asked to sign the person out, the approval screen of a two-admin rule, the
 * device confirmation, whose warning is the defence against a code someone
 * else handed over (ADR-020 §3), and the lines of the account console's
 * connected apps that say who runs an app, whether that was verified and what
 * it may do. Nor one that asks the person to confirm a security change of
 * their account. Their words are QAuth's in every realm, so a write, which no
 * passkey guards, cannot make an unverified app read as vetted, hide what an
 * app may do, or swap a question's yes and no.
 */
export const OVERRIDE_KEY_PATTERN =
  /^(?!ceremony\.(?:consent|logout|approval|device\.confirm)(?:\.|$))(?!account\.(?:connected-apps\.(?:unverified(?:-named|-nameless)?|how|shared-hosting|declared-name|client-id|new-client|scopes?|remove)|action\.confirm|deletion|linked-sign-ins\.(?:what|remove|wallet\.remove)|passkeys\.remove|recovery-codes\.regenerate|security-log\.report|sessions\.everywhere|totp\.remove)(?:\.|$))(?!ui\.confirm-dialog(?:\.|$))(?:ceremony|account|ui)(?:\.[a-z0-9][a-z0-9-]*){1,8}$/;

/** The messages no override reaches: each key, and every key under it. */
export const PROTECTED_OVERRIDE_MESSAGES = [
  'ceremony.consent',
  'ceremony.logout',
  'ceremony.approval',
  'ceremony.device.confirm',
  'account.connected-apps.unverified',
  'account.connected-apps.unverified-named',
  'account.connected-apps.unverified-nameless',
  'account.connected-apps.how',
  'account.connected-apps.shared-hosting',
  'account.connected-apps.declared-name',
  'account.connected-apps.client-id',
  'account.connected-apps.new-client',
  'account.connected-apps.scope',
  'account.connected-apps.scopes',
  'account.connected-apps.remove',
  'account.action.confirm',
  'account.deletion',
  'account.linked-sign-ins.what',
  'account.linked-sign-ins.remove',
  'account.linked-sign-ins.wallet.remove',
  'account.passkeys.remove',
  'account.recovery-codes.regenerate',
  'account.security-log.report',
  'account.sessions.everywhere',
  'account.totp.remove',
  'ui.confirm-dialog',
] as const;

/** The longest key of an override. */
export const OVERRIDE_KEY_MAX_LENGTH = 128;

/** The longest text of an override: QAuth's longest message of those pages is 168 characters. */
export const OVERRIDE_TEXT_MAX_LENGTH = MESSAGE_TEXT_MAX_LENGTH;

/** The most locales the overrides name. */
export const OVERRIDE_MAX_LOCALES = 32;

/** The most messages one locale overrides. */
export const OVERRIDE_MAX_MESSAGES = 1000;

/**
 * The longest the overrides of every locale together may be, as JSON: the
 * policy document is read with the realm, so its size stays bounded well
 * under the admin API's body limit.
 */
export const OVERRIDE_MAX_TOTAL_LENGTH = 256 * 1024;

/**
 * The text of an override: the rule of the APIs that carry it to a page
 * (ADR-019 Decision 6), so a text that is saved is a text that is sent. One
 * line with no control or format character, bidirectional ones included, so it
 * cannot reorder or hide what is around it, and no `<` or `>` but in the tags
 * of QAuth's messages.
 */
const overrideText = z
  .string()
  .min(1)
  .max(OVERRIDE_TEXT_MAX_LENGTH)
  .regex(new RegExp(MESSAGE_TEXT_PATTERN, 'u'), {
    message:
      'is one line of text with no control or format character, no padding, and no < or > but in the tags of QAuth’s messages',
  });

const overrideKey = z
  .string()
  .max(OVERRIDE_KEY_MAX_LENGTH)
  .regex(OVERRIDE_KEY_PATTERN, {
    message:
      'is a message key of the sign-in pages (ceremony.), the account console (account.) or their components (ui.), and not one a person judges another party by: of the consent, sign-out, approval or device confirmation screen, of who runs a connected app and what it may do, or of the confirmation of a security change',
  });

/** At most `max` members. */
const atMost = (max: number) => (record: Record<string, unknown>) =>
  Object.keys(record).length <= max;

/**
 * Localization (`localization`, #695; ADR-020 fork F).
 *
 * QAuth ships English only; the translation infrastructure (#574) and these
 * per-locale overrides ship in 1.0, and the community adds languages. An
 * override replaces one message of the realm's pages in one locale, by its
 * key in QAuth's catalog, with the realm's own words: a different term for
 * "account", a company's name for its sign-in. The page that shows the message
 * formats the override as it formats its own (ICU MessageFormat), so an
 * override keeps the message's placeholders; the admin console checks that
 * against the catalog before it saves, and a page that cannot format an
 * override shows its own message.
 *
 * Display data, like the brand's strings: no change of it alters who can sign
 * in, what a token asserts or where a link goes, so every change is a write.
 */
export const LOCALIZATION_POLICY_GROUP = {
  overrides: policyField(
    z
      .record(
        POLICY_LOCALE_TAG,
        z
          .record(overrideKey, overrideText)
          .refine(atMost(OVERRIDE_MAX_MESSAGES), {
            message: `overrides at most ${OVERRIDE_MAX_MESSAGES} messages`,
          })
      )
      .refine(atMost(OVERRIDE_MAX_LOCALES), {
        message: `names at most ${OVERRIDE_MAX_LOCALES} locales`,
      })
      .refine(
        (overrides) =>
          JSON.stringify(overrides).length <= OVERRIDE_MAX_TOTAL_LENGTH,
        {
          message: `are at most ${OVERRIDE_MAX_TOTAL_LENGTH} characters long together, as JSON`,
        }
      ),
    {
      seedEnv: null,
      default: {},
      direction: 'opaque',
      securityWhen: 'never',
      effects: [],
      secret: false,
      environmentBound: false,
      doc: {
        summary:
          'The realm’s own text for messages of its sign-in pages and account console, by locale and message key, shown in place of QAuth’s.',
        link: groupDocsLink('localization'),
      },
    }
  ),
} as const;
