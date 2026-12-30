/**
 * The refusal of an admin's change of an account through the admin API's
 * account operations (`users.create`, `users.update`, `users.disable`,
 * `users.enable`; ADR-020 §3, issue #1322) and its operations on the
 * account's credentials (`users.links.*`, `users.identifiers.update` and the
 * removals; #1323), its enterprise ID-JAG subjects (`users.idJagSubjects.*`;
 * #432), its sessions and consents (`users.sessions.delete`,
 * `users.consents.delete`; #699) and its required actions
 * (`users.requiredActions.*`, `groups.requiredActionJobs.create`; #700),
 * answered as a problem document
 * (`api-conventions/error-classes.ts`).
 *
 * Kept free of imports so the error registry, and with it the error handler,
 * can load it without loading a route.
 */

/**
 * Why an account is not changed as the call asks:
 *
 * - `service_account`: it is a service account's account (#522), marked or
 *   bound. The service account is switched, and its names are its own,
 *   through its own path.
 * - `administrator`: it holds an admin grant that is not revoked. Disabling
 *   or enabling an admin is the administration's own matter, under the
 *   two-admin rule (#521), which a switch of the account would bypass.
 * - `administrator_credentials`: it holds an admin grant that is not
 *   revoked. An admin's credentials, identifier and contact address change
 *   through `admins.credentials.update` (#1320), under the two-admin rule.
 * - `administrator_sessions`: it holds an admin grant that is not revoked.
 *   Ending one of an admin's sessions or consents is a write, which would let
 *   an admin with `users.write` alone sign a more trusted admin out with no
 *   approval: an admin is signed out through `users.sessions.revokeAll`, a
 *   security operation with an approval.
 * - `administrator_required_actions`: it holds an admin grant that is not
 *   revoked. What an admin must do at the next sign-in, and an admin's
 *   credentials, are the administration's own matter, under the two-admin
 *   rule: a write asks no action of an admin, and clears none.
 * - `profile_schema_missing`: `complete_profile` asks for the fields of the
 *   realm's user profile schema that the person edits (ADR-020 fork E,
 *   #1506), and the schema has none: the step would ask for nothing.
 * - `passkey_sign_in_off`: `setup_passkey` asks for a passkey, and this
 *   server signs in with none (`WEBAUTHN_ENABLED` off), so every sign-in that
 *   owes it would stop at a step no page can serve, or the realm does not
 *   allow passkeys (`signIn.methods`, #1504), so no sign-in would ask for it.
 * - `required_action_reported`: the person asked for the action themselves,
 *   reporting a sign-in that was not theirs, so their password must be
 *   replaced: only a new password clears it.
 * - `mail_unavailable`: the realm cannot send mail from this server, so the
 *   invitation or the link would reach nobody: it has no transport, or this
 *   server cannot open its secret (an `admin` node split from the `api`
 *   role). Set the realm's mail transport, or create the account without an
 *   address.
 * - `account_disabled`: the account is disabled, and gets no set-up or reset
 *   link until it is enabled.
 * - `no_contact_address`: the account has no contact address to send a link
 *   to: neither a password's address nor one its invitation holds.
 * - `identifier_taken`: another account's password signs in with the
 *   address.
 * - `id_jag_subject_taken`: the enterprise ID-JAG subject is linked to
 *   another account of the realm already (#432): one subject resolves to one
 *   account, so it is unlinked there first.
 * - `account_unclaimed`: the account is unclaimed (#641; ADR-017 Decision
 *   8): its password created it, no mailbox proved its address and no
 *   operator verified it, so the first proof of the address's mailbox ends
 *   it. No enterprise subject is linked to it, as no factor binds to it.
 * - `invitation_open`: the account's mailed invitation is open, and a mailed
 *   set-up link opens nothing for an account that holds any credential, an
 *   enterprise subject's link included: the link waits until the invitation
 *   is used, or a copied link replaces it.
 */
export type AccountAdministrationRefusal =
  | 'service_account'
  | 'administrator'
  | 'administrator_credentials'
  | 'administrator_sessions'
  | 'administrator_required_actions'
  | 'profile_schema_missing'
  | 'passkey_sign_in_off'
  | 'required_action_reported'
  | 'mail_unavailable'
  | 'account_disabled'
  | 'no_contact_address'
  | 'address_unproved'
  | 'identifier_taken'
  | 'id_jag_subject_taken'
  | 'account_unclaimed'
  | 'invitation_open';

const MESSAGES: Readonly<Record<AccountAdministrationRefusal, string>> =
  Object.freeze({
    service_account:
      "The account is a service account's: change the service account through its own operations instead.",
    administrator:
      'The account holds an admin grant: an admin is disabled or enabled through the admin operations, under the two-admin rule.',
    administrator_credentials:
      "The account holds an admin grant: an admin's credentials, identifier and contact address change through admins.credentials.update, under the two-admin rule.",
    administrator_sessions:
      'The account holds an admin grant: an admin is signed out through users.sessions.revokeAll, a security operation that needs an approval.',
    administrator_required_actions:
      "The account holds an admin grant: what an admin must do at the next sign-in, and an admin's credentials, change through the admin operations, under the two-admin rule.",
    profile_schema_missing:
      'The realm’s user profile schema has no field the person edits, so a profile completion would ask for nothing: add one first.',
    passkey_sign_in_off:
      'This server signs in with no passkey (WEBAUTHN_ENABLED is off), or the realm does not allow passkeys (signIn.methods), so no sign-in could register the passkey this action asks for.',
    required_action_reported:
      'The person reported a sign-in that was not theirs, so their password must be replaced: only a new password clears this action.',
    mail_unavailable:
      'The realm cannot send mail from this server, so the mail would reach no one: set its mail transport first.',
    account_disabled:
      'The account is disabled: enable it before it gets a set-up or reset link.',
    no_contact_address:
      'The account has no contact address to send a link to: copy a link instead (users.links.copy), or give it an address (users.identifiers.update).',
    address_unproved:
      'No mailbox has proved the contact address, so a self-service reset would not reach it either: copy a link instead (users.links.copy).',
    identifier_taken: "Another account's password signs in with this address.",
    id_jag_subject_taken:
      'Another account of the realm is linked to this enterprise subject: unlink it there first (users.idJagSubjects.delete).',
    account_unclaimed:
      "No mailbox has proved the account's address and no operator verified it, so the address's first mailbox proof would end it: verify it first (users.verify), or link once its owner confirms the address.",
    invitation_open:
      "The account's mailed invitation is still open, and it would open nothing once a subject is linked: link once the invitation is used, or replace it with a copied link (users.links.copy) first.",
  });

/**
 * An account change the admin API does not make as the account or the realm
 * stands: `409`, the `conflict` problem document. Nothing is changed, and no
 * approval is filed for it.
 */
export class AccountAdministrationConflictError extends Error {
  readonly refusal: AccountAdministrationRefusal;
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor(refusal: AccountAdministrationRefusal) {
    super(MESSAGES[refusal]);
    this.refusal = refusal;
    this.name = 'AccountAdministrationConflictError';
  }
}
