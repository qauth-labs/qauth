/** The names an admin or an import gave the account, in the columns of `users`. */
export interface AccountNameParts {
  readonly firstName?: string | null;
  readonly lastName?: string | null;
}

/**
 * The account's first and last name as one: `firstName` / `lastName` are
 * stored separately (both optional), so the non-blank parts are joined with a
 * space. `undefined` when neither is set, never an empty string.
 */
export function joinedNameOf(account: AccountNameParts): string | undefined {
  const parts = [account.firstName, account.lastName].filter(
    (part): part is string => typeof part === 'string' && part.trim().length > 0
  );
  return parts.length > 0 ? parts.join(' ') : undefined;
}
