import type { RealmPolicies } from '@qauth-labs/fastify-plugin-realm-policy';
import {
  TEXT_OVERRIDE_KEY_MAX_LENGTH as ACCOUNT_KEY_MAX_LENGTH,
  TEXT_OVERRIDE_KEY_PATTERN as ACCOUNT_KEY_PATTERN,
} from '@qauth-labs/shared-account-contract';
import {
  MESSAGE_TEXT_MAX_LENGTH,
  MESSAGE_TEXT_PATTERN,
  TEXT_OVERRIDE_KEY_MAX_LENGTH,
  TEXT_OVERRIDE_KEY_PATTERN,
} from '@qauth-labs/shared-interaction-contract';

// The realm's own texts for messages of its pages (#1599, ADR-020 fork F),
// from its `localization` policy, as the Interaction API and the account API
// carry them. Apart from `realm-brand.ts`, which reads the realm's logos: the
// account API reads none (`route-manifest.ts`).

/** A realm's texts for messages of QAuth's pages, by locale and message key. */
export type TextOverrides = Record<string, Record<string, string>>;

/** One line of display text that may hold the tags of QAuth's messages: the contracts' rule. */
const MESSAGE_TEXT = new RegExp(MESSAGE_TEXT_PATTERN, 'u');

/** The keys of the sign-in pages' messages, and of the components they share. */
const CEREMONY_KEYS = {
  pattern: new RegExp(TEXT_OVERRIDE_KEY_PATTERN),
  max: TEXT_OVERRIDE_KEY_MAX_LENGTH,
};

/** The keys of the account console's messages, and of the components it shares. */
const ACCOUNT_KEYS = {
  pattern: new RegExp(ACCOUNT_KEY_PATTERN),
  max: ACCOUNT_KEY_MAX_LENGTH,
};

/**
 * The realm's overrides whose keys `keys` takes, as the contracts carry them:
 * without a text their display rule refuses (a tag of no message of QAuth's, a
 * stray `<`, an invisible character), which the page then shows as QAuth's own
 * message. The policy refuses such a text when it is saved; what is sent is
 * held to the rule here too, whatever a stored document holds.
 *
 * A locale left with no text is left out.
 */
function overridesOf(
  overrides: RealmPolicies['localization']['overrides'],
  keys: { readonly pattern: RegExp; readonly max: number }
): TextOverrides {
  const carried: TextOverrides = {};
  for (const [locale, messages] of Object.entries(overrides)) {
    const texts = Object.entries(messages).flatMap(
      ([key, value]): [string, string][] => {
        if (key.length > keys.max || !keys.pattern.test(key)) return [];
        const text = value.trim();
        return text.length <= MESSAGE_TEXT_MAX_LENGTH && MESSAGE_TEXT.test(text)
          ? [[key, text]]
          : [];
      }
    );
    if (texts.length > 0) carried[locale] = Object.fromEntries(texts);
  }
  return carried;
}

/** The realm's texts for its account console: the `account.` and `ui.` messages (#1599). */
export function accountTextOverrides(
  overrides: RealmPolicies['localization']['overrides']
): TextOverrides {
  return overridesOf(overrides, ACCOUNT_KEYS);
}

/** The realm's texts for its sign-in pages: the `ceremony.` and `ui.` messages (#1599). */
export function ceremonyTextOverrides(
  overrides: RealmPolicies['localization']['overrides']
): TextOverrides {
  return overridesOf(overrides, CEREMONY_KEYS);
}
