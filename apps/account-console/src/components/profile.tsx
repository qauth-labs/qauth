import { Heading, Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { useId } from 'react';

import {
  ADDRESS_PAGE_PATH,
  addressUseOf,
  changeBlocked,
  type ConsoleAddresses,
} from './addresses-data';
import { sectionName } from './console-shell';
import { sectionIntro } from './section';

/**
 * THE PROFILE SECTION (#690; ADR-020 §3): `/profile`, its heading and its
 * line, and the account's email address. The profile's own fields, from the
 * realm's profile schema, join it with #698.
 *
 * - An account that signs in with an address: that address, where security
 *   notices go too, and a link to change it; when the realm lets only an
 *   admin change it, it says so, with no link.
 * - An account that signs in without one, such as a passkey-only account:
 *   its contact address, where security notices go, with a link to change
 *   it; with none, that security notices reach it only through its security
 *   log, and a link to add one.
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
        signIn ? 'sign-in' : addresses.contactAddress === null ? 'none' : 'contact'
      }
    >
      <Heading level={2} id={headingId}>
        {t('account.profile.email.heading')}
      </Heading>
      {signIn ? (
        <>
          <Text>
            {t('account.profile.email.sign-in', { address: addresses.signInAddress ?? '' })}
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
          <Text>{t('account.profile.email.contact', { address: addresses.contactAddress })}</Text>
          <Link href={ADDRESS_PAGE_PATH} className="self-start">
            {t('account.profile.email.change-contact')}
          </Link>
        </>
      )}
    </section>
  );
}

/** The section's page, `/profile`: its heading and line, and the account's email address. */
export function ProfilePage({ addresses }: { readonly addresses: ConsoleAddresses }) {
  const { t } = useTranslator();
  return (
    <div className="flex flex-col gap-6" data-section="profile">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{sectionName(t, 'profile')}</Heading>
        <Text>{sectionIntro(t, 'profile')}</Text>
      </div>
      <EmailAddress addresses={addresses} />
    </div>
  );
}
