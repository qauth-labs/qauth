import { Heading, Link, Text } from '@qauth-labs/ui';
import { LanguagePicker, useTranslator } from '@qauth-labs/ui/i18n';
import { useId, useState } from 'react';

import {
  ADDRESS_PAGE_PATH,
  addressUseOf,
  changeBlocked,
  type ConsoleAddresses,
} from './addresses-data';
import { sectionName } from './console-shell';
import type { ConsoleProfile, ProfileDetailsPreview } from './profile-data';
import {
  FixedDetails,
  ProfileDetailsForm,
  ProfileGroups,
} from './profile-details';
import { sectionIntro } from './section';

/**
 * THE PROFILE SECTION (ADR-020 §3): `/profile`, its heading and its line,
 * then a block for each thing it shows, each only when it has something to
 * show:
 *
 * - the person's details from the realm's profile schema, those they edit as
 *   a form and those they do not as a list (#698, `profile-details.tsx`);
 * - the account's email address (#690);
 * - the person's groups (#698, `profile-details.tsx`);
 * - the language picker (#698, ADR-020 fork F), once the console has more
 *   than one language installed.
 */

/**
 * The account's email address and the way to change it.
 *
 * - An account that signs in with an address: that address, where security
 *   notices go too, and a link to change it; when the realm lets only an
 *   admin change it, it says so, with no link.
 * - An account that signs in without one, such as a passkey-only account:
 *   its contact address, with a link to change it; with none, that security
 *   notices reach it only through its security log, and a link to add one.
 */
function EmailAddress({ addresses }: { readonly addresses: ConsoleAddresses }) {
  const { t } = useTranslator();
  const headingId = useId();
  const signIn = addressUseOf(addresses) === 'sign_in';
  const blocked = changeBlocked(addresses);
  return (
    <section
      aria-labelledby={headingId}
      className="border-border rounded-surface flex flex-col gap-2 border p-4"
      data-profile-email={
        signIn
          ? 'sign-in'
          : addresses.contactAddress === null
            ? 'none'
            : 'contact'
      }
    >
      <Heading level={2} id={headingId}>
        {t('account.profile.email.heading')}
      </Heading>
      {signIn ? (
        <>
          <Text>
            {t('account.profile.email.sign-in', {
              address: addresses.signInAddress ?? '',
            })}
          </Text>
          {blocked ? (
            <Text size="sm" tone="muted" data-address-blocked="">
              {t('account.profile.email.blocked')}
            </Text>
          ) : (
            <Link href={ADDRESS_PAGE_PATH} className="self-start">
              {t('account.profile.email.change')}
            </Link>
          )}
        </>
      ) : addresses.contactAddress === null ? (
        <>
          <Text>{t('account.profile.email.none')}</Text>
          <Link href={ADDRESS_PAGE_PATH} className="self-start">
            {t('account.profile.email.add-contact')}
          </Link>
        </>
      ) : (
        <>
          <Text>
            {t('account.profile.email.contact', {
              address: addresses.contactAddress,
            })}
          </Text>
          <Link href={ADDRESS_PAGE_PATH} className="self-start">
            {t('account.profile.email.change-contact')}
          </Link>
        </>
      )}
    </section>
  );
}

/** The languages the pages can be shown in, as a form of buttons; nothing while there is one. */
function Language({
  languages,
  csrf,
}: {
  readonly languages: readonly string[];
  readonly csrf: string;
}) {
  const { t, locale } = useTranslator();
  const headingId = useId();
  if (languages.length < 2) return null;
  return (
    <section
      aria-labelledby={headingId}
      className="border-border rounded-surface flex flex-col gap-2 border p-4"
      data-profile-language=""
    >
      <Heading level={2} id={headingId}>
        {t('account.profile.language.heading')}
      </Heading>
      <Text tone="muted">{t('account.profile.language.intro')}</Text>
      <LanguagePicker
        current={locale}
        locales={languages}
        action={LANGUAGE_ACTION}
        fields={{ csrf }}
      />
    </section>
  );
}

/** Where the language picker posts: `LANGUAGE_PATH` of `server/language.ts`, which a page cannot import. */
const LANGUAGE_ACTION = '/actions/language';

/** The section's page, `/profile`. */
export function ProfilePage({
  profile: loaded,
  addresses,
  languages,
  csrf,
  preview,
}: {
  readonly profile: ConsoleProfile;
  readonly addresses: ConsoleAddresses;
  readonly languages: readonly string[];
  readonly csrf: string;
  readonly preview?: ProfileDetailsPreview;
}) {
  const { t } = useTranslator();
  /** The profile as loaded, then as each save answered it. */
  const [profile, setProfile] = useState(loaded);
  return (
    <div className="flex flex-col gap-6" data-section="profile">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{sectionName(t, 'profile')}</Heading>
        <Text>{sectionIntro(t, 'profile')}</Text>
      </div>
      <ProfileDetailsForm
        profile={profile}
        csrf={csrf}
        preview={preview}
        onSaved={setProfile}
      />
      <FixedDetails profile={profile} />
      <EmailAddress addresses={addresses} />
      <ProfileGroups groups={profile.groups} />
      <Language languages={languages} csrf={csrf} />
    </div>
  );
}
