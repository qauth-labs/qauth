import type { TablePrivilege } from '../role-grants';
import { DATABASE_ROLES, type DatabaseRole } from './roles';

/**
 * THE GRANTS MAP (ADR-019 Decisions 8 and 9, issue #498): for each table,
 * which service role's database user may `SELECT`, `INSERT`, `UPDATE` or
 * `DELETE` it. A role a table does not name holds nothing on it.
 *
 * Each role gets what its code runs: the repositories the auth server builds
 * for it (`repositoriesFor` in `apps/auth-server/src/app/service-roles.ts`),
 * the boot steps it runs, its jobs, and the signer's own key store. The
 * container suite `apps/auth-server/src/app/database-users.integration.test.ts`
 * runs each role's routes and jobs as its user and fails on a permission
 * error. A privilege a
 * repository method needs only through `RETURNING`, `ON CONFLICT`, a lock
 * (`FOR UPDATE`) or a trigger counts as needed.
 *
 * What the map keeps from a role, on purpose:
 *
 * - `realm_keys`, the private keys: only `signer` reads or writes it. Every
 *   other role verifies with `realm_public_keys`, which it may only read;
 *   only `signer` writes a published key. What `admin` shows of a realm's
 *   keys (#1510) it reads through the function of migration 0127, which
 *   names no column of a key's material or its wrapping.
 * - `events`: the roles that write events (`web`, `api`, `admin` for the
 *   events of an admin operation, such as `user.verified`, and `signer` for
 *   the audit events of the key rotation job, #542) may only insert,
 *   and read what they need through the functions of migrations 0033,
 *   0055 and 0084, never by SELECT on the table: it holds every realm's
 *   request IPs, user agents and admin diffs (`eventsWriterGrantStatements`).
 *   The event API (#539), on `admin`, reads pages through `events_read_page`
 *   and `events_read_window_end` (0084), with the event viewers' filters
 *   through 0115's `events_read_page`, and the oldest event each category
 *   keeps through `events_oldest_kept` (#706). They take any realm, as the admin
 *   listener serves an operator's grants on every realm: the admin pipeline
 *   decides which realm a caller reads, not the database. What they bound is
 *   the read itself: committed rows below the caller's own horizon, at most
 *   5000 rows scanned and 1000 returned a call.
 * - `delivery` gets its outbox and nothing beyond it (ADR-019 Decision 8):
 *   the event store, its queue and the columns that say where an event goes
 *   (`eventDeliveryGrantStatements`), and, since the retention job runs on
 *   it, what that job reads (`eventRetentionGrantStatements`). It deletes
 *   events through `events_delete_expired` (0147, #1866) alone, which applies
 *   the realm's retention and the chain's rules itself. It runs no
 *   default realm boot step, so it never writes `realms`. Like every role,
 *   it registers in the node list (#499), through its functions alone.
 * - `deployment_nodes`, the node list: no role holds anything on the table.
 *   Every role executes the four functions of migration 0077, which set the
 *   times from the database's clock and mark seen or remove only the rows
 *   the caller's own database user registered.
 * - `admin_grants`, who administers: every role that reads it only reads it.
 *   A change of an account's credentials, identifier or contact address moves
 *   its grants' `last_security_change_at` through the function of migration
 *   0074 alone, which `web`, `api` and `admin` execute (#521).
 * - `audit_logs`: read-only since #458, and nothing reads it at run time, so
 *   no role holds anything on it.
 * - `roles`, `user_roles`, `groups`, `group_members`, `group_roles` and
 *   `oauth_client_roles` (#1511): only the admin API writes them (#1324). An account created on any path joins
 *   its realm's default groups through the trigger of migration 0099, as the
 *   table's owner, so no other role writes `group_members`. `api` reads them,
 *   for the role and group mappers of the token and userinfo endpoints'
 *   claim step (#703) and for the groups an account's profile shows (#698),
 *   and nothing more.
 * - No role holds `TRUNCATE`, `REFERENCES` or `TRIGGER`, owns a table, or can
 *   create one: only the migration runner's user, the owner, changes the
 *   schema.
 *
 * `web`, `api`, `admin` and `signer` each run the default realm's boot step
 * (#484), which creates the realm on a fresh database, adds its hosts and
 * seeds its policies, so each may insert and update `realms` and insert
 * `realm_hosts`. No role deletes either.
 */

/** For each table, the privileges each role holds on it. */
export type TableGrants = Readonly<
  Record<
    string,
    Readonly<Partial<Record<DatabaseRole, readonly TablePrivilege[]>>>
  >
>;

/**
 * For each table, the columns each role may read, where it holds no
 * table-wide `SELECT` on it.
 */
export type ColumnGrants = Readonly<
  Record<string, Readonly<Partial<Record<DatabaseRole, readonly string[]>>>>
>;

/**
 * For each function a migration took `EXECUTE` from `PUBLIC` on, the roles
 * that may execute it, by the signature `GRANT` spells.
 */
export type FunctionGrants = Readonly<Record<string, readonly DatabaseRole[]>>;

/** The whole map. */
export interface DatabaseGrantsMap {
  readonly tables: TableGrants;
  readonly columns: ColumnGrants;
  readonly functions: FunctionGrants;
}

const S: readonly TablePrivilege[] = Object.freeze(['SELECT']);
const SI: readonly TablePrivilege[] = Object.freeze(['SELECT', 'INSERT']);
const SD: readonly TablePrivilege[] = Object.freeze(['SELECT', 'DELETE']);
const SU: readonly TablePrivilege[] = Object.freeze(['SELECT', 'UPDATE']);
const SUD: readonly TablePrivilege[] = Object.freeze([
  'SELECT',
  'UPDATE',
  'DELETE',
]);
const SIU: readonly TablePrivilege[] = Object.freeze([
  'SELECT',
  'INSERT',
  'UPDATE',
]);
const SID: readonly TablePrivilege[] = Object.freeze([
  'SELECT',
  'INSERT',
  'DELETE',
]);
const SIUD: readonly TablePrivilege[] = Object.freeze([
  'SELECT',
  'INSERT',
  'UPDATE',
  'DELETE',
]);
const I: readonly TablePrivilege[] = Object.freeze(['INSERT']);

/** Every table of the schema, in name order, with the roles that hold anything on it. */
export const TABLE_GRANTS: TableGrants = Object.freeze({
  // Act-chain tokens issued to admins (#523): written in the transaction of
  // the admin operation that mints one, read by the account API (`api`) on
  // every call made with one. Written once: no role updates or deletes it.
  admin_act_sessions: { api: S, admin: SI },
  // Approval requests for security operations (#512): filed, approved,
  // consumed and expired on the admin listener, and deleted by its purge job,
  // 90 days after they expired (#903). The approval page (#617),
  // on `web`, reads and decides them through the functions of migration 0093
  // alone (FUNCTION_GRANTS below), and holds nothing here.
  admin_approvals: { admin: SIUD },
  // The admin audit log (#448): appended in the admin pipeline's
  // transaction; its trigger reads the chain head and the checkpoints. The
  // account API (`api`) appends the row of each call an admin makes with an
  // act-chain token through the functions of migration 0082 alone (#523,
  // FUNCTION_GRANTS below), and holds nothing here; `web` appends the row of
  // each decision the approval page records (#617) the same way, through
  // migrations 0082 and 0093.
  admin_audit_log: { admin: SI },
  admin_audit_log_checkpoints: { admin: S },
  // One-time admin enrolments (#602): written by the host's break-glass
  // command as the owner, and by the admin API through migration 0096's
  // functions alone (#1320). `web`, which serves the enrolment step of the
  // Interaction API (#621), reads whether a token may still be redeemed and
  // redeems it, once, through the conditional update the trigger
  // `admin_enrolments_use_once` guards. It inserts and deletes nothing.
  admin_enrolments: { web: SU },
  // Who administers (#510): read on every admin request and at sign-in and
  // token issuance. A security change of an account moves its grants'
  // last_security_change_at through migration 0074's function, never through
  // UPDATE (#521). The admin API grants and revokes through migration 0096's
  // functions alone (#1320, FUNCTION_GRANTS below), and holds no write here.
  admin_grants: { web: S, api: S, admin: S },
  // Custom admin roles (#510): the admin API creates, changes and deletes a
  // realm's through migration 0096's functions alone (#1320).
  admin_roles: { web: S, api: S, admin: S },
  // What agents did, as others report it (#1678): `api` alone takes the reports and
  // reads them, and its purge job deletes the old ones. Nothing changes one. They
  // are claims, so no role that sends events out reads them.
  agent_actions: { api: SID },
  // The avatars of a realm's agents (#1654, ADR-014 §13): `web` shows one on
  // the consent step of a tree that roots in the agent; the account API, on
  // `api`, stores and deletes its owner's. `admin` shows it on the agent's page in
  // the admin console, also where the profile is private (#1730).
  agent_avatars: { web: S, api: SIUD, admin: S },
  // The platform identities of the agents (#1654): the account API, on `api`,
  // makes and removes them, and the credential service there reads them at
  // every use. Nothing updates one. `admin` reads the agent's public name on each
  // platform and nothing else of it (COLUMN_GRANTS below, #1730).
  agent_bindings: { api: SID },
  // The handles no agent gets again (#1654): read by the trigger
  // `agents_handle_not_retired`, and written by the functions that delete an account
  // (migration 0163, #1715), as the table's owner. No role holds anything
  // on it, so none can free a handle or list those of people who are gone.
  agent_handles_retired: {},
  // The agent token ledger (#1672): the token endpoint, on `api`, records each
  // token of an Authority Tree and locks its rows, which takes UPDATE; the
  // purge job, on `api` too, deletes the rows past the retention.
  agent_token_ledger: { api: SIUD },
  // What ended in the trees (#1702): only the function of migration 0153 writes
  // a row. `api` marks each once it has stored its security events (#1736), and
  // its purge job of the ledger deletes the old ones.
  agent_tree_ends: { api: SUD },
  // The agents of a realm (#1654, ADR-014 §13): their owners create and change
  // them in the account API, on `api`, and the authorization endpoint, on
  // `web`, reads the one a request names. The deletion of an account reads
  // those it owns (#1664, #1715): on `api`, on `admin`, and on `web`, where an
  // admin approves it. No role deletes one: an agent is retired with `active`,
  // and its id and handle stay taken. One goes only with its owner's account, by
  // the functions that delete that.
  agents: { web: S, api: SIU, admin: S },
  // The developer API's client API keys.
  api_keys: { api: SIU },
  // Read-only since #458 and read by nothing at run time.
  audit_logs: {},
  // Only the purge job, on `api`, deletes the expired rows of the four
  // short-lived token tables (`purge-expired.ts`). `admin` spends the
  // unredeemed codes of the sessions an account's deletion ends (#681), as
  // every session revocation does.
  authorization_codes: { web: SIU, api: SIUD, admin: SU },
  // The node list (#499): no role holds anything on it. Every node
  // registers, marks seen, removes and lists itself through the functions of
  // migration 0077 (FUNCTION_GRANTS below).
  deployment_nodes: {},
  // Since #711 `api` purges the expired rows and nothing writes one. `web` and
  // `api` keep the rest for this release: nodes of the previous one still
  // write here during a rolling upgrade. Narrow it to `{ api: SD }` in the next.
  email_verification_tokens: { web: SIU, api: SIUD },
  // The retention job's anchor of each realm's admin chain (#536).
  // Moved by migration 0147's function alone (FUNCTION_GRANTS below).
  event_chain_anchors: { delivery: S },
  // The delivery queue (#460). `api` enqueues the SSF verification event for
  // a stream and reads a stream's delivery status; `admin` enqueues a
  // webhook subscription's test event (`webhooks.test`, #537).
  // `admin` also reads a webhook subscription's deliveries and their
  // attempts (`webhooks.deliveries.list`, #538) and sends a finished one
  // again through migration 0094's function alone (FUNCTION_GRANTS below);
  // `delivery` writes each attempt's row as it records the attempt.
  event_deliveries: { api: SI, admin: SI, delivery: SIU },
  event_delivery_attempts: { admin: S, delivery: I },
  event_delivery_positions: { delivery: SIUD },
  // The newest transaction a cursor in the plain form may name (#1868):
  // written once, by migration 0146, and read by the event API, on `admin`.
  event_plain_cursor_limits: { admin: S },
  // Per realm and category, the newest event deleted (#539): moved by a
  // trigger on `events` in every deleting statement, as the table's owner,
  // so no role writes it; read by the event API, on `admin`, to refuse a
  // cursor older than what was deleted.
  event_retention_marks: { admin: S },
  // The event store (#457): written by `web` and `api`, by `admin` for the
  // events its operations record (`user.verified`, #1052), and by `signer`
  // for the steps of the key rotation job (`key.rotated`, #542); read by
  // `delivery` alone, which writes only the event of a webhook subscription
  // it disabled (`webhook.subscription_disabled`, #538), and deletes only
  // events whose retention has ended (#1866), each through a function of its
  // own (0094 and 0147, FUNCTION_GRANTS below).
  events: { web: I, api: I, admin: I, signer: I, delivery: S },
  // A realm's flat groups, their accounts and the roles they carry (#1324):
  // the admin API writes and reads them. An account created on any path joins
  // the realm's default groups through migration 0099's trigger, as the
  // table's owner. Nothing updates a membership or a group's role. The claim
  // step of the token and userinfo endpoints, on `api`, reads an account's
  // groups and the roles they carry for the role and group mappers (#703).
  group_members: { api: S, admin: SID },
  group_roles: { api: S, admin: SID },
  groups: { api: S, admin: SIUD },
  // The uploaded logos of a realm's clients (#1511): `web` serves them on the
  // realm's origin; only the admin API's client logo operations write them.
  oauth_client_logos: { web: S, admin: SIUD },
  // The roles a client's service account holds (#1511): the claim step of a
  // `client_credentials` token, on `api`, reads them for the role mappers;
  // the admin API and its realm import assign and remove them. Nothing
  // updates one.
  oauth_client_roles: { api: S, admin: SID },
  // A client's secrets (#606): `api` reads them to authenticate a client and
  // records each one's last use, and with `admin` adds and retires them (the
  // developer and admin APIs). `web` authenticates no client; a client it
  // stores from a CIMD document gets its secret here, if any, through the
  // trigger `oauth_clients_secret_sync` (migration 0102), as the table's
  // owner.
  oauth_client_secrets: { api: SIUD, admin: SIUD },
  // `web` stores CIMD clients as it fetches their documents; `api` also
  // registers, updates and deletes clients, and so does `admin` for any
  // client of a realm it administers (#632). `delivery` reads columns only.
  oauth_clients: { web: SIU, api: SIUD, admin: SIUD },
  // A user's consents: `web` and `api` grant, read and revoke them. `admin`
  // lists an account's and revokes one (`users.consents.*`), and reads them
  // for its export of the account (`users.export`, #699); it grants none.
  oauth_consents: { web: SIU, api: SIU, admin: SU },
  oid4vp_request_states: { web: SIU, api: SIUD },
  // The protected resources each realm registered (#1087): read by every
  // path that grants a user's scopes (`web` authorizes and shows consent,
  // `api` redeems codes and refreshes), written by the admin API and, for a
  // developer's own (#605), by the developer API on `api`.
  protected_resources: { web: S, api: SIUD, admin: SIUD },
  // Each realm's AuthMethod plugins (#600): enabled and configured by admin,
  // which also deletes a plugin's state when it deletes the provider the
  // plugin is in the realm (#714). `api` reads the two switches alone
  // (COLUMN_GRANTS below).
  realm_auth_method_plugins: { web: S, admin: SIUD },
  // Each realm's brand logos (#695): the admin API stores, lists, reads and
  // deletes them. The roles whose mail carries the logo read it (#693); the
  // ceremony app that shows one will need its own read.
  realm_brand_logos: { web: S, api: S, admin: SIUD },
  realm_hosts: { web: SI, api: SI, admin: SI, signer: SI },
  // The kids an emergency retirement denied (#551): every role's verifiers
  // and key readers check them; only the signer, which marks the key
  // compromised in the same transaction, writes one.
  realm_key_denylist: { web: S, api: S, admin: S, signer: SI, delivery: S },
  // The private keys, wrapped under the KEK: the signer's alone.
  realm_keys: { signer: SIUD },
  // The published keys: every role verifies with them; only the signer
  // publishes. A key's deletion removes its row through the foreign key.
  realm_public_keys: { web: S, api: S, admin: S, signer: SIU, delivery: S },
  // Each realm's scope catalog (#702): read by every path that grants a
  // user's or a client's scopes, by discovery and by the consent step (`web`
  // and `api`), written by the admin API. A realm's system scopes are seeded
  // by the trigger `realms_seed_system_scopes`, as the table's owner.
  realm_scopes: { web: S, api: S, admin: SIUD },
  // The realms' secret policy values, as ciphertext (#529): the signer seeds
  // them, admin writes them, and the mail senders of `web`, which mails the
  // hosted pages' codes, and `api` read them (#711).
  realm_secrets: { web: S, api: S, admin: SIU, signer: SIU },
  // The realm-wide sign-outs of the admin API (#1510), asked for by an admin
  // or by an emergency key retirement: the admin role writes the row, moves
  // it batch by batch and reads it. `api` reads it before it collects a
  // device authorization's approval, which a sign-out ends and no session
  // row holds. Nothing deletes one but the realm's cascade.
  realm_session_revocations: { api: S, admin: SIU },
  // Each realm's generic upstream OIDC providers (#639): `web` lists them on
  // the sign-in pages and loads one at the upstream callback; `admin` adds,
  // changes and removes them (#714). `api` reads what names one, never its
  // config (COLUMN_GRANTS below, #1507).
  realm_upstream_providers: { web: S, admin: SIUD },
  realms: { web: SIU, api: SIU, admin: SIU, signer: SIU },
  // `admin` issues none: it revokes every token of a client whose
  // first-party profile an admin removed (#632), an `UPDATE … RETURNING`.
  refresh_tokens: { web: SIU, api: SIUD, admin: SU },
  // An admin's request that every member of a group take a required action
  // (#700): the admin API writes the job, its batches move its counts and
  // cursor, and the admin API reads it. Nothing deletes a row but the
  // group's or the realm's cascade.
  required_action_jobs: { admin: SIU },
  // A realm's roles (#1324): the admin API creates, changes, deletes and
  // lists them, and its user list filters by the role an account holds
  // (#1322). The claim step, on `api`, reads an account's for the role
  // mappers (#703).
  roles: { api: S, admin: SIUD },
  // The service accounts of the admin API (#522): the token endpoint, on
  // `api`, reads a client's service account for every `client_credentials`
  // request, and the admin API, on `admin`, reads a caller's on every call.
  // `web` reads it too, as it reads `admin_grants`: the approval page (#617)
  // resolves its approver as the admin API resolves a caller. Written by no
  // role through a table grant: the host's `service-accounts` command writes
  // it as the owner, and the admin API (#1320) through migration 0096's
  // functions alone, as the command does.
  service_accounts: { web: S, api: S, admin: S },
  // An account's deletion through the admin API (#681) ends its sessions as
  // every revocation does: it deletes and returns their registry rows.
  session_clients: { web: SID, api: SID, admin: SD },
  // The refresh families a logout-only session's codes started (#1144): the
  // code exchange, on `api`, links a family's first token; ending one session
  // reads the links, on `web` (a sign-out) and on `api` (the account API),
  // and so does ending one client's part of a session, on
  // `api` (the developer API) and on `admin` (#625). Purging a session
  // deletes its rows through the cascade.
  session_refresh_families: { web: S, api: SI, admin: S },
  // Only the session purge, on `web`, deletes a session (`session-purge.ts`).
  // `admin` ends every session of an account it deletes (#681), locking and
  // revoking them as the session repository's `revokeForUser` does, before the
  // deletion's cascade removes the rows.
  sessions: { web: SIUD, api: SIU, admin: SU },
  // The signed SETs of poll streams (#1659): `api` hands them out and deletes
  // them. `delivery` keeps each one through a function of migration 0143, and
  // reads how many wait but no SET (COLUMN_GRANTS below). What a refused or
  // requeued SET changes on its delivery, `api` writes through the functions of
  // 0143 alone.
  ssf_poll_sets: { api: SD },
  // The SSF streams (#410): managed on `api`, read by the delivery route.
  ssf_stream_subjects: { api: SIUD },
  ssf_streams: { api: SIUD, delivery: S },
  // A realm's token mappers (#703): the claim step of the token and userinfo
  // endpoints, on `api`, reads the ones that apply to a token, and the
  // consent pages, on `web`, the audience mappers whose resources they list.
  // Only `admin` writes them: its mapper operations (#704), each a security
  // operation behind an approval.
  token_mappers: { web: S, api: S, admin: SIUD },
  // The uploaded icons of a realm's upstream providers (#714): `web` serves
  // them on the realm's origin to its sign-in page; only the admin API's
  // provider operations write them.
  upstream_provider_icons: { web: S, admin: SIUD },
  // The mappers of a realm's upstream providers (#713): the upstream sign-in,
  // on `web`, reads the ones of the provider a person came back from. Only
  // `admin` writes them: the operations `upstreamProviders.mappers.*`, each a
  // security operation behind an approval, and the configure of a plugin
  // another package takes over, which removes the earlier one's.
  upstream_provider_mappers: { web: S, admin: SIUD },
  // The admin API reads a realm's attributes for its user list's attribute
  // filter and its read of one account (#1322); it writes none.
  user_attributes: { web: SIU, api: SIU, admin: S },
  // `admin` holds no table grant on it: what `users.verify` shows of an
  // account's credentials comes through `user_credential_proofs` (#1052), and
  // its user list and read of an account (#1322) read the columns
  // COLUMN_GRANTS below names, never `credential_data`. A removal
  // deletes the row: a passkey's or an authenticator app's on the hosted
  // account page, on `web` (#844), and in the account API, on `api`
  // (#1108), and an upstream account's unlink on `api` (#670).
  user_credentials: { web: SIUD, api: SIUD },
  // The browsers that signed in to each account (#689): the browser
  // sign-ins, on `web`, read an account's row for the device cookie's id,
  // add one for a new browser, move a known one's last-seen time, and
  // delete the least recently seen past the account's cap. No other role
  // reads it: the security log's "new device" entries are events.
  user_devices: { web: SIUD },
  // The invitations of the accounts an admin created (#1322): written by the
  // admin API through `users_invite` (migration 0098) alone, with the account
  // it invites; read by its user list and read of an account. A row holds a
  // set-up token's hash, never the token.
  user_invitations: { admin: S },
  // Each account's recovery codes (#649): the sign-in engine, on `web`,
  // reads an account's codes, takes one (an `UPDATE … WHERE used_at IS NULL`)
  // and replaces a set (a `DELETE` and an `INSERT` in one transaction) when
  // it shows a new one. The account API, on `api`, counts the unused ones
  // (`account.signInMethods.get`, #1107), and its removal of a passkey or
  // authenticator app that is still new deletes the account's set (#1108;
  // ADR-017 Decision 8, #1064), as the hosted page's removal does on `web`.
  // Its regeneration and the first set of an authenticator app it binds
  // replace the set and mark it confirmed, an `UPDATE` (#1109).
  user_recovery_codes: { web: SIUD, api: SIUD },
  // The actions a user must take at the next sign-in (#635): the sign-in
  // engine, on `web`, reads and deletes a user's rows; `api` (the account
  // console's "this wasn't me") and `admin` (an admin's request) add them,
  // and the account API's password change, on `api`, deletes the user's
  // `update_password` (#1107), as the hosted page's does on `web`. `admin`
  // lists an account's and clears one an admin asked for (#700). `SELECT`
  // stays with `INSERT` for the `RETURNING` of the write. Nothing updates a
  // row.
  user_required_actions: { web: SID, api: SID, admin: SID },
  // Which account holds which role directly (#1324): the admin API assigns
  // and removes a role, and its user list filters by it (#1322). Nothing
  // updates a row. The claim step, on `api`, reads an account's for the role
  // mappers (#703).
  user_roles: { api: S, admin: SID },
  // Each user's session epoch (#642): the owner's password reset advances it
  // (an upsert: `INSERT … ON CONFLICT DO UPDATE`), on `web` and, at the
  // authorization challenge endpoint (#665), on `api`; the browser-session
  // lookup and the sign-in engine read it. Nothing deletes a row but the
  // user's or the realm's cascade.
  user_session_epochs: { web: SIU, api: SIU },
  // `web` and `api` create accounts and record sign-ins; `admin` finds
  // the account behind an admin token, lists and reads a realm's accounts
  // (#1322), and records an operator's verification of one only through
  // `users_record_operator_verification` (`users.verify`, #1052). No role
  // deletes one through a table grant: `admin` locks and deletes an account
  // only through the functions of migration 0080 (`users.delete`, #681), and
  // creates, renames, disables and enables one only through those of
  // migration 0098 (#1322).
  users: { web: SIU, api: SIU, admin: S },
  // The webhook subscriptions (#537): `admin` creates, changes, rotates and
  // deletes them; the signer role's job ends a rotation's overlap, which
  // reads them and clears `previous_secret_expires_at`. The webhook route,
  // on `delivery` (#538), reads the columns it delivers by (COLUMN_GRANTS
  // below) and counts failures and disables through migration 0094's
  // function alone.
  webhook_subscriptions: { admin: SIUD, signer: SU },
});

/**
 * The columns `api` reads of an approval: whether the approval an admin's
 * act-chain token ran on is still `consumed` (#523).
 *
 * The columns `api` reads of a realm's generic upstream providers: what the
 * account API names a linked account's provider by, and which ones it offers
 * to link (#1507). Never `config`, which holds each one's client and its
 * sealed secret: only a sign-in, on `web`, speaks to a provider.
 *
 * The columns `delivery` reads of tables it may not read whole: whether a
 * stream may receive events and where its subjects point, and a client's
 * back-channel logout metadata (`EVENT_DELIVERY_COLUMNS`), and each realm's
 * event retention
 * (`EVENT_RETENTION_REALM_COLUMNS`).
 *
 * The columns `admin` reads of an account's credentials for the admin API's
 * user list and read (#1322): never `credential_data`.
 *
 * The columns `signer` reads to sign an upstream provider's client
 * assertions (#1073): whose client they speak for, the switch, and what
 * finds them. Of a plugin's state, the assertion client the admin API stores
 * beside it, never its config or its sealed secrets; of a generic provider,
 * its config, whose client id and authentication method name it.
 */
export const COLUMN_GRANTS: ColumnGrants = Object.freeze({
  // Whether the approval an act-chain token ran on is still consumed (#523):
  // the account API reads its status, never its request, display or digest.
  admin_approvals: { api: ['id', 'realm_id', 'status'] },
  // What an agent is publicly called on each platform, for its page in the admin
  // console (#1730): never which upstream identity and key a binding mints from
  // (`adapter_ref`), its address, nor what the platform answered (`proof`).
  agent_bindings: {
    admin: ['agent_id', 'realm_id', 'platform', 'external_login'],
  },
  oauth_clients: {
    delivery: [
      'id',
      'enabled',
      'suspended',
      'scopes',
      'realm_id',
      'client_id',
      'backchannel_logout_uri',
      'backchannel_logout_uri_source',
      'backchannel_logout_session_required',
      'id_token_signed_response_alg',
    ],
  },
  realms: {
    delivery: [
      'id',
      'ssf_transmitter_enabled',
      'issuer',
      'name',
      'user_event_retention_days',
      'admin_event_retention_days',
    ],
  },
  realm_auth_method_plugins: {
    // Whether a plugin's verified switch is on: the claims of an account
    // assert an attribute the plugin's provider verified only while it is.
    // With whether the realm has the plugin on, it also says whether an
    // account the plugin created may own an agent (#1656).
    api: ['realm_id', 'plugin_type', 'enabled', 'marks_verified'],
    signer: [
      'realm_id',
      'plugin_type',
      'enabled',
      'assertion_client_id',
      'assertion_issuer',
      'assertion_algorithm',
    ],
  },
  realm_upstream_providers: {
    api: [
      'realm_id',
      'type',
      'display_name',
      'display_order',
      'hidden',
      'enabled',
      'marks_verified',
    ],
    signer: ['realm_id', 'type', 'enabled', 'config'],
  },
  ssf_poll_sets: {
    delivery: ['stream_id', 'expires_at'],
  },
  ssf_stream_subjects: {
    delivery: [
      'stream_id',
      'event_subject_type',
      'event_subject_id',
      'ended_at',
    ],
  },
  // What the admin API's user list and read of an account show and filter of
  // its credentials (#1322): each one's type, whether it is the primary
  // identity or disabled, when it was made, and the identifier it answers to
  // (`external_sub`; the API shows a password's alone). Never
  // `credential_data`, which holds the hashes and secrets.
  user_credentials: {
    admin: [
      'id',
      'user_id',
      'realm_id',
      'provider_type',
      'external_sub',
      'is_primary',
      'disabled_at',
      'created_at',
    ],
  },
  // Whether an account holds recovery codes, how many it has left and when
  // it got them, which the admin API's account state reads to show and to
  // version before an admin removes them (#1323). Never a code's hash or
  // lookup digest.
  user_recovery_codes: {
    admin: ['realm_id', 'user_id', 'created_at', 'used_at'],
  },
  // Where the webhook route sends (#538), never a subscription's secret
  // reference: the signer alone resolves it.
  webhook_subscriptions: {
    delivery: ['id', 'realm_id', 'url', 'event_types', 'categories', 'enabled'],
  },
});

/**
 * The node list's functions (migration 0077, #499): list the live nodes,
 * register a node, mark it seen, and remove it. Every role executes them.
 */
export const DEPLOYMENT_NODE_FUNCTIONS = Object.freeze([
  '"deployment_nodes_live"(bigint)',
  '"deployment_nodes_register"(uuid, text[], text, text, jsonb, bigint)',
  '"deployment_nodes_heartbeat"(uuid, text[], text, text, jsonb, bigint)',
  '"deployment_nodes_remove"(uuid)',
] as const);

/** The functions a migration took from PUBLIC, and the roles that execute them. */
export const FUNCTION_GRANTS: FunctionGrants = Object.freeze({
  // An admin event's chain head and the row the writer's own transaction
  // wrote (migration 0033): the event writers, `delivery` among them for the
  // event of a webhook subscription it disabled (#538).
  '"events_admin_chain_head"(uuid)': [
    'web',
    'api',
    'admin',
    'signer',
    'delivery',
  ],
  '"events_own_row"(uuid)': ['web', 'api', 'admin', 'signer', 'delivery'],
  // The event store's lag, which every process that builds the events
  // repository reports on its metrics: `admin` builds it too since it writes
  // the events of its operations (#1052), and `signer` since its key
  // rotation job writes its steps' (#542).
  '"events_oldest_unread_time"()': [
    'web',
    'api',
    'admin',
    'signer',
    'delivery',
  ],
  // One page of a realm's events and the end of the window it scanned
  // (migration 0084, #539): the event API, on `admin`, which reads only the
  // realm the admin pipeline authorized.
  '"events_read_page"(uuid, xid8, bigint, integer, text[], text, text, text, bigint)':
    ['admin'],
  '"events_read_window_end"(uuid, xid8, bigint)': ['admin'],
  // The same read with the event viewers' filters (actor, request address,
  // target, end time), and the oldest event each category keeps (migration
  // 0115, #706): the event API on `admin`, as above.
  '"events_read_page"(uuid, xid8, bigint, integer, text[], text, text, text, bigint, text, text, text, bigint)':
    ['admin'],
  '"events_oldest_kept"(uuid)': ['admin'],
  // The account security log (migration 0118, #689): a page of one
  // account's own user events, one of them by id, and which of its sign-ins
  // it already reported. The account API, on `api`, which reads only the
  // token's own account.
  '"events_security_log_page"(uuid, text, jsonb, bigint, bigint, uuid, integer)':
    ['api'],
  '"events_security_log_entry"(uuid, text, uuid)': ['api'],
  '"events_security_log_reported"(uuid, text, text, text[])': ['api'],
  // An operator's verification of an account (`users.verify`, migration
  // 0070, #1052): what the account's credentials prove, read without their
  // secrets, and the write of the verification's two columns alone.
  '"user_credential_proofs"(uuid, uuid)': ['admin'],
  '"users_record_operator_verification"(uuid, uuid, uuid, bigint)': ['admin'],
  // A change of an account's credentials, identifier or contact address
  // (migration 0074, #521): the two-admin rule's 7-day window moves on the
  // account's live grants. The account API (`api`), the hosted pages and
  // sign-in flows (`web`) and the admin API (`admin`) make such changes.
  '"admin_grants_record_security_change"(uuid, uuid)': ['web', 'api', 'admin'],
  // Whether an event about a user can still reach an SSF stream (migration
  // 0055): the subject sweep, an `api` job.
  '"ssf_subject_events_pending"(uuid, text)': ['api'],
  // Whether the fan-out has yet to pass an event about a user (migration
  // 0131): the same job.
  '"ssf_subject_fan_out_pending"(uuid, text)': ['api'],
  // Keeping a SET for a poll stream's receiver (migration 0143, #1659): the
  // delivery route, which holds no INSERT on the table.
  '"ssf_poll_sets_store"(uuid, uuid, text, jsonb, bigint, bigint)': [
    'delivery',
  ],
  // The SETs of a poll stream that failed or go back to the queue (migration
  // 0143, #1659): the poll route, the stream's status and update, and the
  // expiry job. `api` holds no UPDATE on `event_deliveries`.
  '"ssf_poll_sets_fail"(uuid, uuid[], text[], bigint)': ['api'],
  '"ssf_poll_sets_requeue"(uuid, bigint)': ['api'],
  // The node list (migration 0077, #499): every node, whatever its roles,
  // registers itself at boot, marks itself seen every 30 seconds, removes
  // itself when it closes and lists the live nodes to compare its
  // configuration digest. The functions set the times from the database's
  // clock and change only the caller's own database user's rows; no role
  // holds anything on the table.
  ...Object.fromEntries(
    DEPLOYMENT_NODE_FUNCTIONS.map((signature) => [signature, DATABASE_ROLES])
  ),
  // A service account's client suspended through the admin API ends what its
  // account was issued (migration 0078, #522): `admin` holds no UPDATE on
  // `users`, and the function moves only that account's not_valid_before.
  '"service_accounts_end_tokens"(uuid, uuid)': ['admin'],
  // An admin's deletion of an account (`users.delete`, migration 0080, #681):
  // the lock that keeps anything from being added to the account until the
  // deletion commits, and the deletion, which refuses a service account's
  // account and one that holds an admin grant, and takes the agents of the
  // account with it (migration 0163, #1715). `admin` holds no UPDATE and no
  // DELETE on `users`. The lock is a person's own deletion's too (#692).
  '"users_lock_for_deletion"(uuid, uuid)': ['admin', 'api'],
  '"users_delete_account"(uuid, uuid)': ['admin'],
  // A person's deletion of their own account through the account API
  // (migration 0120, #692): whether the account is one its person may delete,
  // which refuses a service account's and an admin's, and the deletion, which
  // reads that again under the lock, and that no agent of the account is active
  // (migration 0163, #1715), and takes the API keys and clients the account owns as
  // a developer and its agents with it. `api` holds no DELETE on `users` or `agents`.
  '"users_self_deletion_allowed"(uuid, uuid)': ['api'],
  '"users_delete_own_account"(uuid, uuid)': ['api'],
  // The admin API's account operations (migration 0098, #1322): an account
  // created with its invitation, the account locked for a change, its names
  // changed, and the account disabled or enabled. The writes refuse a service
  // account's account; the switch refuses an admin's too. `admin` holds no
  // INSERT or UPDATE on `users`. The lock for a change is also the first of an
  // account's deletion, a person's own and an unclaimed account's included (#1725).
  '"users_invite"(uuid, varchar, varchar, varchar, bytea, bigint, bigint)': [
    'admin',
  ],
  '"users_update_profile"(uuid, uuid, varchar, varchar, bigint)': ['admin'],
  '"users_lock_for_change"(uuid, uuid)': ['web', 'api', 'admin'],
  '"users_set_enabled"(uuid, uuid, boolean)': ['admin'],
  // An account's profile values (migration 0113, #697): one field's value
  // written under the editor's profile source, unverified, and the other
  // profile source's row of the field deleted. It refuses another source and
  // a key that names a claim the server sets, so no row of an upstream
  // provider, a wallet or the person's registered address is reached; it
  // refuses a service account's account. `admin` holds no write on
  // `user_attributes`. `web` runs it for the person's own values at a sign-in
  // or a registration (the `profile` step, #1506), and `api` for the person's
  // own edit through the account API (#698).
  '"user_attributes_set_profile_value"(uuid, uuid, text, text, text, bigint)': [
    'admin',
    'web',
    'api',
  ],
  // The admin API's operations on a user's credentials (migration 0100,
  // #1323): the account's one set-up or reset link replaced, its credentials
  // read as a removal reads them (never a secret), one passkey, authenticator
  // app, upstream identity or wallet binding removed, its recovery codes
  // deleted, and the address its password signs in with changed. Each
  // refuses a service account's account and an admin's. `admin` holds no
  // write on `user_credentials`, `user_recovery_codes` or `user_invitations`.
  '"users_issue_setup_link"(uuid, uuid, varchar, varchar, bytea, bigint, bigint)':
    ['admin'],
  '"user_credentials_for_removal"(uuid, uuid)': ['admin'],
  '"users_remove_credential"(uuid, uuid, uuid)': ['admin'],
  '"users_delete_recovery_codes"(uuid, uuid)': ['admin'],
  '"users_change_password_identifier"(uuid, uuid, varchar)': ['admin'],
  // Which of the listed accounts' passwords still hold the PBKDF2 hash an
  // import gave them (migration 0122, #1342): the user list and read show the
  // format's name, and nothing else of the hash. `admin` reads no
  // `credential_data`.
  '"user_credentials_imported_hash_formats"(uuid, uuid[])': ['admin'],
  // A person's own change of the address their password signs in with,
  // through the account API (migration 0119, #690): the new address
  // verified, and the old one's verification tokens and the account's set-up
  // or reset link deleted. `api` holds no grant on `user_invitations`.
  '"users_change_own_password_identifier"(uuid, uuid, varchar, varchar)': [
    'api',
  ],
  // The account's contact address by the admin API's rule, which reads its
  // set-up or reset link, and a person's own change of the contact address
  // of an account without a password, which stops that link (migration 0119,
  // #690). A security notice goes to that address, so the role that serves
  // sign-in reads it too (#693): the one address of the one account it names,
  // and never the link, which no role but `admin` reads.
  '"users_own_contact_address"(uuid, uuid)': ['web', 'api'],
  '"users_change_own_contact_address"(uuid, uuid, varchar, varchar)': ['api'],
  // An operator's link of an enterprise ID-JAG subject to an account, and its
  // removal (migration 0105, #432; ADR-011 gate 14): the one row the
  // jwt-bearer grant resolves the subject by, of an enterprise subject's type
  // alone, so no upstream or wallet account is linked or removed through it.
  // Each refuses a service account's account and an admin's. `admin` still
  // holds no write on `user_credentials`.
  '"users_link_id_jag_subject"(uuid, uuid, text, text)': ['admin'],
  '"users_unlink_id_jag_subject"(uuid, uuid, uuid)': ['admin'],
  // The end of every link to an upstream provider the admin API deletes or
  // points at another issuer or key set (migration 0124, #714): upstream
  // identities of that provider alone. `admin` still holds no write on
  // `user_credentials`.
  '"upstream_provider_end_links"(uuid, text)': ['admin'],
  // The set-up step a set-up link opens (migration 0101, #1388): whether a
  // token may still be redeemed, read when the link is opened, and its one
  // redemption, in the transaction that stores the account's first password
  // or passkey, which the function refuses for an account that may no longer
  // be set up through it. `web` holds no grant on `user_invitations`.
  '"user_invitations_find_redeemable"(uuid, bytea, bigint)': ['web'],
  '"user_invitations_redeem"(uuid, uuid, uuid, bigint, uuid)': ['web'],
  // A reset link's redemption (#1388), in the transaction that replaces the
  // account's password through it.
  '"user_invitations_redeem_reset"(uuid, uuid, uuid, bigint, uuid)': ['web'],
  // The end of the unused link of an account whose password is replaced
  // (migration 0133): by the person's own change, on `api`, or by a reset, on
  // `web` and at the authorization challenge endpoint, on `api`.
  '"user_invitations_end"(uuid, uuid)': ['web', 'api'],
  // The first mailbox proof ends an unclaimed account (migration 0104, #641;
  // ADR-017 Decision 8): the account and its password credential locked while
  // it is unclaimed, and its deletion with the API keys and clients it owns
  // as a developer, which refuses every account that is not. A registration
  // or a reset proves the mailbox on the hosted pages, on `web`, and at the
  // authorization challenge endpoint (#665), on `api`. Neither holds DELETE
  // on `users`, nor `web` on `oauth_clients` or `api_keys`.
  '"users_lock_unclaimed"(uuid, uuid, varchar)': ['web', 'api'],
  '"users_end_unclaimed"(uuid, uuid, varchar)': ['web', 'api'],
  // The administration of admins through the admin API (migration 0096,
  // #1320): an admin account with its one-time enrolment, a new enrolment for
  // one, the removal of one of its credentials, a grant written and one
  // revoked, a custom admin role created, changed and deleted (a change of
  // what it gives moves its live grants' last_security_change_at, #521), and a
  // service account bound to its client, switched and deleted. Each refuses
  // what its own guard does not hold, whoever calls it. `admin` writes no
  // account, enrolment, credential, grant, role or service account through a
  // table grant.
  '"admin_enrolments_issue"(uuid, uuid, bytea, bigint, bigint)': ['admin'],
  '"admin_enrolments_reissue"(uuid, uuid, bytea, bigint, bigint)': ['admin'],
  '"admin_credentials_remove"(uuid, uuid, uuid)': ['admin'],
  // What a change of an admin's credentials ends beside them (migration
  // 0137): the enrolment nobody used, and the recovery codes.
  '"admin_enrolments_withdraw"(uuid, uuid)': ['admin'],
  '"admin_recovery_codes_delete"(uuid, uuid)': ['admin'],
  '"admin_grants_insert"(uuid, uuid, text, uuid, uuid, uuid)': ['admin'],
  '"admin_grants_revoke"(uuid, uuid)': ['admin'],
  '"admin_roles_create"(uuid, text, jsonb)': ['admin'],
  '"admin_roles_update"(uuid, uuid, jsonb, boolean, jsonb, boolean)': ['admin'],
  '"admin_roles_delete"(uuid, uuid)': ['admin'],
  '"service_accounts_bind"(uuid, text, uuid, uuid)': ['admin'],
  '"service_accounts_set_enabled"(uuid, uuid, boolean)': ['admin'],
  '"service_accounts_delete"(uuid, uuid)': ['admin'],
  // The realm lifecycle operations of the admin API (migration 0088, #694):
  // a realm's deletion, never the operator realm's; the removal of a realm's
  // endpoint host, never its issuer host; and the operator-realm split, only
  // from the deployment's only realm onto a new one that holds no account:
  // the operator flag, which a trigger keeps every role from clearing through
  // its UPDATE grant on realms, the revocation of the grants the former
  // operator realm's accounts hold on other realms, which grant nothing, and
  // the new operator realm's first admin. `admin` deletes no realm or realm
  // host and writes no account, enrolment or grant through a table grant.
  '"realms_delete"(uuid)': ['admin'],
  '"realm_hosts_remove_endpoint"(uuid, text)': ['admin'],
  '"realms_split_operator"(uuid, uuid, uuid, bytea, bigint, bigint, uuid)': [
    'admin',
  ],
  // What the admin API shows of a realm's keys and of its ended sessions
  // (migration 0127, #1510): every key's kid, purpose, state and dates, never
  // its material nor what wraps it, so `admin` still holds nothing on
  // `realm_keys`; and which clients the end of a named session was told to by
  // back-channel logout and where each delivery stands, read from `events`,
  // which `admin` still only writes.
  '"realm_keys_metadata"(uuid)': ['admin'],
  '"session_logout_deliveries"(uuid, uuid[])': ['admin'],
  // The audit row of a call an admin makes with an act-chain token (migration
  // 0082, #523): the realm's chain head under its lock, and the row, whose
  // actor and act chain the token's admin_act_sessions row decides. The
  // account API (`api`) reads and writes nothing else of the log.
  '"admin_audit_act_chain_head"(uuid)': ['web', 'api'],
  '"admin_audit_append_act_chain_call"(uuid, text, bigint, bytea, bytea, text, text, text, jsonb, text, bigint)':
    ['api'],
  // The approval page (migration 0093, #617): an approval as an approver
  // reads it, without the request it binds or its nonce; an approver's
  // approval or decline, by the same conditional updates the admin listener
  // makes, the approval checked against the requester and two-admin rules the
  // rows decide; and the audit row of the decision, which must match what the
  // approval holds, after the chain head above. The web role reads and
  // writes nothing else of the approvals or the log. The database cannot
  // verify the passkey assertion or work out the approve permission: for
  // those it takes the word of the web process, which verifies the factor.
  '"admin_approval_for_approver"(uuid, uuid)': ['web'],
  '"admin_approval_add_approval"(uuid, uuid, integer, uuid, uuid, text, text, bigint, uuid, bigint)':
    ['web'],
  '"admin_approval_deny"(uuid, uuid, integer, bigint)': ['web'],
  '"admin_audit_append_approval_decision"(uuid, uuid, bigint, bytea, bytea, text, uuid, text, text, jsonb, jsonb, text, bigint)':
    ['web'],
  // A webhook subscription's count of its finished events, which disables it
  // after WEBHOOK_DISABLE_AFTER_FAILURES failed ones in a row (migration
  // 0094, #538): the webhook route, on `delivery`, which holds no UPDATE on
  // `webhook_subscriptions`. An admin's redelivery of a finished webhook
  // delivery (`webhooks.deliveries.redeliver`): `admin`, which holds no
  // UPDATE on `event_deliveries`.
  '"webhook_subscriptions_record_delivery"(uuid, uuid, boolean, bigint, integer)':
    ['delivery'],
  // The one event `delivery` writes, `webhook.subscription_disabled`, of a
  // subscription the same transaction disabled: `delivery` holds no INSERT
  // on `events` (ADR-019 Decision 8).
  '"events_append_webhook_subscription_disabled"(uuid, uuid, varchar, varchar, bigint, varchar, varchar, jsonb, varchar, varchar, varchar, varchar, varchar, varchar, jsonb, smallint, bytea, bytea)':
    ['delivery'],
  // The retention job's delete (migration 0147, #1866): a batch of one realm's
  // events whose retention has ended, admin events never before 90 days and
  // only from the start of the chain, whose anchor it moves. `delivery` holds
  // no DELETE on `events` and no write on `event_chain_anchors`.
  '"events_delete_expired"(uuid, text, bigint, xid8, bigint, integer, bigint[])':
    ['delivery'],
  '"event_deliveries_redeliver"(uuid, uuid, uuid, bigint)': ['admin'],
  // A page of a webhook subscription's deliveries with each event's type,
  // filtered by result and type (migration 0125, #1509): `admin`, which
  // holds no SELECT on `events`.
  '"event_deliveries_read_history"(uuid, uuid, bigint, uuid, integer, text, text[])':
    ['admin'],
  // The end of a node of an Authority Tree with everything below it, or of the
  // whole tree with its refresh tokens (migration 0153, #1702). The revocation
  // endpoint, on `api`, calls it; `web` and `admin` end grants too, and hold
  // nothing on the ledger.
  '"agent_tree_end"(uuid, uuid, uuid, uuid, text, text, bigint)': [
    'web',
    'api',
    'admin',
  ],
  // How many live nodes a change of clients would end, as a number alone
  // (migration 0158, #1725), for the previews of the admin API: `admin` holds
  // nothing on the ledger.
  '"agent_nodes_ending"(uuid, text[], text[])': ['admin'],
  // What ends and counts the live trees of one agent (migration 0162, #1704):
  // the account API, on `api`, for the agent's owner, and the admin API, on
  // `admin`, which holds nothing on the ledger and reads the ids of the agent's
  // revoked tokens alone, which it puts on the denylist. Whoever ends them locks
  // the agent's row, and so does whoever issues a code for the agent, on `web`, or
  // redeems one, on `api`. That is a function of its own, since `web` and `admin` may
  // not change an agent.
  '"agents_lock"(uuid, uuid)': ['web', 'api', 'admin'],
  '"agent_trees_end"(uuid, uuid, text, text, bigint)': ['api', 'admin'],
  '"agent_trees_count"(uuid, uuid[], bigint, bigint)': ['api', 'admin'],
  '"agent_tokens_revoked"(uuid, uuid, bigint, bigint, uuid, integer)': [
    'api',
    'admin',
  ],
  // The live trees of one agent and how many nodes they have (migration 0164,
  // #1730), for the agent's page in the admin console and for the approver of their
  // end. Neither answers a key, a scope, a purpose or an agent's own session id.
  '"agent_live_sessions"(uuid, uuid, bigint, bigint, bigint, uuid, integer)': [
    'admin',
  ],
  '"agent_live_totals"(uuid, uuid, bigint, bigint)': ['admin'],
  // The admin audit log's prune and the admin chain's trigger function stay
  // with the owner: no role runs them.
});

/** The map {@link databaseUserGrantStatements} applies. */
export const DATABASE_GRANTS: DatabaseGrantsMap = Object.freeze({
  tables: TABLE_GRANTS,
  columns: COLUMN_GRANTS,
  functions: FUNCTION_GRANTS,
});
