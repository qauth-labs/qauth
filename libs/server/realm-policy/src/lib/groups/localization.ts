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
 * Never a message of the screens where a person decides on another party's
 * request ({@link PROTECTED_OVERRIDE_SCREENS}): the consent screen, whose
 * text says who is asking, whether this service verified it, what it may do
 * and where the answer goes (ADR-019 Decision 6), the sign-out screen, which
 * says who asked to sign the person out, and the approval screen of a
 * two-admin rule. Their words are QAuth's in every realm, so a write, which
 * no passkey guards, cannot make an unverified app read as vetted or swap a
 * screen's Allow and Deny.
 */
export const OVERRIDE_KEY_PATTERN =
  /^(?!ceremony\.(?:consent|logout|approval)(?:\.|$))(?:ceremony|account|ui)(?:\.[a-z0-9][a-z0-9-]*){1,8}$/;

/** The screens no override reaches: the prefixes of their message keys. */
export const PROTECTED_OVERRIDE_SCREENS = [
  'ceremony.consent',
  'ceremony.logout',
  'ceremony.approval',
] as const;

/** The longest key of an override. */
export const OVERRIDE_KEY_MAX_LENGTH = 128;

/** The longest text of an override: QAuth's longest message of those pages is 168 characters. */
export const OVERRIDE_TEXT_MAX_LENGTH = 1000;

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
 * One line of text with no control character (C0, C1) and no bidirectional
 * override or isolate (ADR-019 Decision 6): an override is shown as a message
 * of QAuth's own, so it may not reorder or hide what is around it.
 */
const OVERRIDE_TEXT_PATTERN =
  // eslint-disable-next-line no-control-regex -- refusing control characters is the point
  /^[^\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]+$/;

const overrideText = z.string().min(1).max(OVERRIDE_TEXT_MAX_LENGTH).regex(OVERRIDE_TEXT_PATTERN, {
  message: 'is one line of text with no control character or bidirectional override',
});

const overrideKey = z.string().max(OVERRIDE_KEY_MAX_LENGTH).regex(OVERRIDE_KEY_PATTERN, {
  message:
    'is a message key of the sign-in pages (ceremony.), the account console (account.) or their components (ui.), and not of the consent, sign-out or approval screen',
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
        z.record(overrideKey, overrideText).refine(atMost(OVERRIDE_MAX_MESSAGES), {
          message: `overrides at most ${OVERRIDE_MAX_MESSAGES} messages`,
        })
      )
      .refine(atMost(OVERRIDE_MAX_LOCALES), {
        message: `names at most ${OVERRIDE_MAX_LOCALES} locales`,
      })
      .refine((overrides) => JSON.stringify(overrides).length <= OVERRIDE_MAX_TOTAL_LENGTH, {
        message: `are at most ${OVERRIDE_MAX_TOTAL_LENGTH} characters long together, as JSON`,
      }),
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
