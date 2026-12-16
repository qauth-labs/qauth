import type { AdminSchemas } from '@qauth-labs/admin';
import { useTranslator } from '@qauth-labs/ui/i18n';

import type { ConsoleView } from '../server/console-data';
import { useUtcTime } from './administration';

/**
 * WHAT THE USERS SCREENS SHARE (#681): how an account is named, what its
 * sign-in methods and its set-up link are called, and the addresses of the
 * users pages for the realm the pages act on.
 */

/** An account's name: its first and last name, or `null` when it has neither. */
export function accountName(
  user: Pick<AdminSchemas.AdminUser, 'firstName' | 'lastName'>
): string | null {
  const name = [user.firstName, user.lastName]
    .filter((part): part is string => part !== null && part.trim() !== '')
    .join(' ')
    .trim();
  return name === '' ? null : name;
}

/**
 * What the screens call an account: its name, else its password's address,
 * else its set-up link's address, else its id. It names the account on its
 * page and in a typed confirmation; nothing looks an account up by it.
 */
export function accountLabel(
  user: Pick<AdminSchemas.AdminUser, 'id' | 'firstName' | 'lastName' | 'credentials' | 'invitation'>
): string {
  return (
    accountName(user) ??
    user.credentials.find((credential) => credential.type === 'password')?.identifier ??
    user.invitation?.address ??
    user.id
  );
}

/** A sign-in method's name: the known types in words, any other by its type. */
export function useMethodName(): (type: string) => string {
  const { t } = useTranslator();
  return (type) => {
    switch (type) {
      case 'password':
        return t('admin.users.method.password');
      case 'webauthn':
        return t('admin.users.method.webauthn');
      case 'totp':
        return t('admin.users.method.totp');
      default:
        return type;
    }
  };
}

/** The sign-in method types the filter offers by name; the admin API takes any other too. */
export const KNOWN_METHODS = ['password', 'webauthn', 'totp'] as const;

/** Where an account's set-up link stands: none, waiting, used or expired, in words. */
export function useInvitationText(): (
  invitation: AdminSchemas.AdminUserInvitation | null
) => string | null {
  const { t } = useTranslator();
  const time = useUtcTime();
  return (invitation) => {
    if (invitation === null) return null;
    if (invitation.usedAt !== null) {
      return t('admin.users.invitation.used', { time: time(invitation.usedAt) });
    }
    if (Date.parse(invitation.expiresAt) <= Date.now()) {
      return t('admin.users.invitation.expired', { time: time(invitation.expiresAt) });
    }
    return t('admin.users.invitation.pending', { time: time(invitation.expiresAt) });
  };
}

/**
 * The address of a users page for the realm the pages act on, with `query`:
 * the realm stays picked (`?realm=`) when it is not the console's own.
 */
export function usersHref(
  view: ConsoleView,
  path: string,
  query: Readonly<Record<string, string>> = {}
): string {
  const params = new URLSearchParams({
    ...(view.selected.id === view.realm.id ? {} : { realm: view.selected.id }),
    ...query,
  }).toString();
  return params === '' ? path : `${path}?${params}`;
}

/** The page of one account. */
export const userPath = (userId: string) => `/users/${encodeURIComponent(userId)}`;
