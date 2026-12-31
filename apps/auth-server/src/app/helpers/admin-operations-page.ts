import {
  SECURITY_EFFECT_DESCRIPTIONS,
  SECURITY_EFFECTS,
  type SecurityEffect,
} from '@qauth-labs/shared-validation';

import type { AdminOperation, OperationRegistry } from './admin-operations';
import type { ReservedOperation } from './admin-operations-reserved';
import { ADMIN_SCOPES } from './admin-scopes';

/**
 * The docs page `reference/security-operations.md`, rendered from the
 * operation registry and the reserved table (#508). Generated, never edited by
 * hand: `pnpm nx test auth-server -- -u` rewrites it, and
 * `admin-operations-page.test.ts` fails while the committed page differs.
 */

/** The page, from the repository root. */
export const SECURITY_OPERATIONS_PAGE_PATH =
  'apps/docs-site/src/content/docs/reference/security-operations.md';

/** The date the page's hand-written prose was last checked; change it with the prose. */
export const SECURITY_OPERATIONS_PAGE_LAST_VERIFIED = '2026-12-10';

/** Where the registry lives, as the page names it. */
const REGISTRY_PATH = 'apps/auth-server/src/app/helpers/admin-operations.ts';
const RESERVED_PATH =
  'apps/auth-server/src/app/helpers/admin-operations-reserved.ts';

const code = (value: string) => `\`${value}\``;
const codeList = (values: readonly string[]) =>
  values.length === 0 ? 'none' : values.map(code).join(', ');

/**
 * A table cell: backslashes and pipes escaped, newlines flattened. The
 * backslash goes first, or a `\|` in the text would end the cell.
 */
const tableCell = (value: string) =>
  value
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\s+/g, (run) => (run.includes('\n') ? ' ' : run));

/** The Effects table: each tag and what an operation with it changes. */
function effectTable(): string {
  return [
    '| Effect | An operation with it |',
    '| --- | --- |',
    ...SECURITY_EFFECTS.map(
      (effect) =>
        `| ${code(effect)} | ${tableCell(SECURITY_EFFECT_DESCRIPTIONS[effect])} |`
    ),
  ].join('\n');
}

function operationRow(operation: AdminOperation): string {
  const decided =
    operation.classify === undefined ? '' : ' Decided per request.';
  const sealed =
    operation.secretMembers === undefined
      ? ''
      : ` Takes ${codeList(operation.secretMembers)} only sealed.`;
  const guards = operation.selfProtecting === true ? ' Self-protecting.' : '';
  return `| ${code(operation.id)} | ${operation.class} | ${codeList(operation.effects)} | ${codeList(operation.permissions)} | ${tableCell(operation.description + decided + sealed + guards)} |`;
}

/** The Operations section: a table, or a sentence when none is registered. */
function operationSection(operations: readonly AdminOperation[]): string {
  if (operations.length === 0) {
    return 'No admin operation is registered yet.';
  }
  return [
    '| Operation | Class | Effects | Permissions | Description |',
    '| --- | --- | --- | --- | --- |',
    ...operations.map(operationRow),
  ].join('\n');
}

/** The Reserved operations section: one table per effect, an entry under each of its effects. */
function reservedSection(registry: OperationRegistry): string {
  const sections: string[] = [];
  for (const effect of SECURITY_EFFECTS) {
    const entries = registry.reserved.filter((entry) =>
      entry.effects.includes(effect)
    );
    if (entries.length === 0) continue;
    sections.push(
      [
        `### ${code(effect)}`,
        '',
        '| Operation | Effects | Per request | Registered | Source | Description |',
        '| --- | --- | --- | --- | --- | --- |',
        ...entries.map(
          (entry: ReservedOperation) =>
            `| ${code(entry.id)} | ${codeList(entry.effects)} | ${entry.requestDependent === true ? 'yes' : 'no'} | ${registry.get(entry.id) === undefined ? 'no' : 'yes'} | ${tableCell(entry.source)} | ${tableCell(entry.description + (entry.selfProtecting === true ? ' Self-protecting.' : ''))} |`
        ),
      ].join('\n')
    );
  }
  return sections.join('\n\n');
}

/** The security cases of the request-dependent entries: one list per entry. */
function vectorSection(registry: OperationRegistry): string {
  return registry.reserved
    .filter((entry) => entry.requestDependent === true)
    .map((entry) =>
      [
        `#### ${code(entry.id)}`,
        '',
        ...(entry.vectors ?? []).map(
          (vector) =>
            `- ${tableCell(vector.name)}: at least ${codeList(vector.effects)}.`
        ),
      ].join('\n')
    )
    .join('\n\n');
}

/** Effects with no reserved operation, named so the page never hides a gap. */
function unreservedEffects(registry: OperationRegistry): SecurityEffect[] {
  return SECURITY_EFFECTS.filter(
    (effect) =>
      !registry.reserved.some((entry) => entry.effects.includes(effect))
  );
}

/**
 * The whole page, before formatting, rendered from `registry` and its
 * reserved table. The test that generates the page formats it with Oxfmt and
 * compares it with the committed file.
 */
export function renderSecurityOperationsPage(
  registry: OperationRegistry
): string {
  const gaps = unreservedEffects(registry);
  return `---
title: Security operations
description: What makes an admin operation a security operation, the effect tags, every admin operation with its class and effects, and the reserved operation ids, generated from the registry in apps/auth-server.
sidebar:
  order: 7
lastVerified: '${SECURITY_OPERATIONS_PAGE_LAST_VERIFIED}'
---

<!-- Generated from ${REGISTRY_PATH} by its tests. Do not edit by hand: change the registry and run \`pnpm nx test auth-server -- -u\`. -->

An admin API operation needs \`${ADMIN_SCOPES.security}\` because of what it does, not because of
the screen it sits on ([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/),
Decision 7). Each admin operation is defined once, in the registry in \`${REGISTRY_PATH}\`, with
its class, the effects that make it a security operation and the
[permissions](/reference/admin-permissions/) it needs. This page is generated from that registry.
${registry.all.length === 0 ? '\nNo admin operation is registered yet, so no admin route can pass the boot check below: the\nrules are in place for the operations to come.\n' : ''}
## Effects

${effectTable()}

The list is closed. A definition that names another value is refused, and a request whose
classification names one counts as a security operation. The tags are published on each admin
operation of the OpenAPI document as \`x-qauth-effects\`
([API conventions](/reference/api-conventions/#openapi)).

## Rules

- An operation is of class \`security\` if and only if it has at least one effect. The registry
  refuses a \`read\` or \`write\` operation with an effect, and a \`security\` operation with none.
- Its class is the strictest class among its permissions (\`read\` < \`write\` < \`security\`). So an
  operation with an effect needs a \`security\` permission, which only \`${ADMIN_SCOPES.security}\` lets a
  token use: no role reaches it through \`${ADMIN_SCOPES.write}\`.
- An operation whose request decides what it needs, such as a policy patch or a realm-file import,
  declares the strictest case (class \`security\`, every effect it may have and every permission it
  may need) and a \`classify\` function. \`classify\` is pure: it reads copies of the request's
  method, path parameters, query and body, and the operation's current state, and returns the
  class, the effects and the permissions that request needs, within the declaration. A merge
  patch's field that \`classify\` has no rule for fails closed only when \`classify\` takes the
  changed fields from the body, with \`mergePatchLeafPaths(body)\` (which walks the body's own
  keys: an array is one field, a \`null\` member is a change), and classifies them with
  \`classifyByField\`, which throws on a field its table does not hold. A request-dependent merge
  patch operation uses that pattern; a \`classify\` that reads only the fields it expects never
  sees the others.
- By effect, a policy change that lengthens an access-token, refresh-token or session lifetime or
  the key rotation interval, or shortens or switches off audit-event retention, is
  \`posture-loosening\`, a security change. Shortening a lifetime or lengthening retention is a
  write.
- An operation that reads state to classify names the version of the state it read
  (\`stateVersion\`). The classification carries it, a request without \`If-Match\` is answered
  428 and one whose \`If-Match\` names another version 412, both before the handler, and the handler's write is conditional on that
  version (or loads, classifies and writes in one transaction under \`SELECT … FOR UPDATE\`), so
  it never writes state other than the state it classified.
- \`users.verify\` and \`users.delete\` read a narrower state than the account, so \`If-Match\` may
  also name the \`ETag\` \`users.get\` answers (\`loadEntityVersion\`). The handler then compares it
  again under its lock and answers 412 when it moved. An approval binds the narrower state alone.
  A caller that may not read the account (\`users.read\`) is answered 412 to any \`ETag\`, so the
  answer never says whether it guessed what the account holds.
- The admin pipeline classifies every request after validation and before the handler. The
  handler receives the classification and cannot lower it, and every later stage reads the same
  one. The path parameters, query and body it classified are frozen: a stage that changes them
  fails the request. A binary body cannot be frozen, so the classification carries its SHA-256
  digest (\`bodyDigest\`), which approval and apply bind to. The listener's authorization stage
  (\`authorize\`) is required and runs on every request right after the classification.
- Fail closed: when \`classify\` throws, meets a field it has no rule for, or returns an unknown
  member, effect, class or permission, or more than the operation declares, the request needs the
  operation as declared: \`security\`, with every declared effect and permission.
- At boot, the admin listener refuses a route that names no registered operation, and one whose
  \`operationId\`, \`x-qauth-class\`, \`x-qauth-permission\`, \`x-qauth-effects\` or
  \`x-qauth-two-admin\` differs from the registry. The classification stage is registered before
  every route, and checks each route again on its first request. In CI, the API conventions check
  fails when an admin operation of the OpenAPI document disagrees with the registry.
- Every admin operation, of any class, is served by exactly one route: the admin listener refuses
  to boot a second route that names an operation another route already serves. A \`HEAD\` route
  beside it is checked as any route, but is never the operation's route.
- A security operation runs only with a fresh approval bound to that exact request
  ([API conventions](/reference/api-conventions/#approvals)). So each one an admin route performs
  registers a renderer (\`render\`): what its approver is shown of one request, typed display data
  built when the approval is filed from the filed request and, for an operation that reads state,
  the state read then, whose version the approval binds. The renderer takes the value a change
  replaces (\`before\`) from that state, never from the request; an approval whose renderer shows a
  \`before\` without a state to read it from is never filed. The approval stores the display data, and never
  the body. The admin listener refuses to boot such a route without
  one. Filing an approval (\`approvals.create\`) and withdrawing one (\`approvals.cancel\`) need
  what the operation it is for needs, so they declare every effect and permission and decide per
  request; they, and \`users.delete\` by a service account the operator gave \`account-closer\` on
  the realm ([below](#unattended-account-deletion)), are the only security operations that run
  without an approval.
- The approval binds the request as its route parses it, so the route of a security operation
  parses all of it, and the admin listener refuses to boot one that does not: it has one method, a
  Zod object schema for its path parameters that names every parameter of its URL, a Zod body
  schema under every method that carries a body (all but \`GET\`, \`HEAD\` and \`TRACE\`), and a
  Zod query schema if it has one. Its handler reads only the parsed path parameters, query and
  body, and those schemas are deterministic: no default a parse makes up anew, such as a random id
  or the current time, since the filed request and its retry are parsed apart.
- A security operation takes a secret only sealed. An approval keeps \`op_hash\`, a digest of the
  request it binds, with its nonce, and a copy of the approvals table taken while it is open (a
  dump, a replica, a WAL archive) lets anyone test a guessed body against them; so a secret, such
  as a password or a client secret, is never in a security operation's body in the clear. The
  operation declares the members of its body that carry one (\`secretMembers\`, JSON Pointers in
  which \`*\` stands for every member of a record or item of an array), each takes
  \`{ "sealed": … }\` (\`SEALED_VALUE_SCHEMA\`), and the admin listener refuses to boot its route
  when its body schema holds a declared member to any other schema. A caller seals the value first
  with \`secrets.seal\`, which encrypts it with the realm's \`data_at_rest\` key for that
  operation, that member and the request's path parameters, with what the route binds beside them
  (\`config.sealScope\`, such as the package and type of the plugin a configure names), changes
  nothing and records no value. The handler opens it only for its own operation, that member, its
  own path parameters and the realm, and refuses one sealed for any other with 400. The
  operation's renderer names a secret member and never shows its sealed value: an approval whose
  renderer does is never filed. The listener cannot tell a secret from a plain string by its
  schema, so a member the operation does not declare is not checked: the operation that sets a
  secret declares it, in its body. A security operation takes no secret in its path or query.
- A security operation's handler makes an effect outside the database, such as a KMS or KEK call,
  a mail or an outbound request, only through a record its transaction writes and that is acted
  on after the commit (an outbox), or after the commit itself. An operation that rolls back leaves
  its approval \`approved\`, so a retry may run it again: an effect made before the rollback
  would be made twice, or once with no change and no audit row to show for it.

These are not security operations:

- Sending a set-up or reset link to the contact address already on the account. The link reaches
  only the person a self-service reset reaches. Copying the link is a security operation.
- Brand strings and links. They are display data, under \`${ADMIN_SCOPES.write}\`.
- Anything outside the admin API. The developer API's changes to a client the caller owns
  ([ADR-012](/reference/records/adr/012-dynamic-client-ownership/)) and the account API's changes
  to the caller's own account keep their own rules.

## Fresh sign-in

A person runs a security operation only right after signing in
([#959](https://github.com/qauth-labs/qauth/issues/959)). The admin API refuses a request
classified \`security\`, filing and withdrawing an approval included, whose token's sign-in
(\`auth_time\`) is more than 300 seconds old, the window the account API gives its own sensitive
changes. It answers 401 \`insufficient_user_authentication\` with \`max_age\` 300 and the
challenge \`DPoP error="insufficient_user_authentication", max_age="300"\`, before the approval
gate, and the call does not run. The client sends the admin to the authorization endpoint for a
new sign-in and repeats the call with the new token; an approval the refused call named was not
used, and serves the repeated call while it lasts.

- The check reads the token alone, never the client that obtained it or its consent. A token
  refreshed from an older sign-in keeps that sign-in's \`auth_time\`. A token that names no
  sign-in, or carries an act chain, never counts as fresh.
- A service account has no sign-in, and the check passes it: its security operation runs only on
  a human admin's fresh approval, which stands in for its own, or unattended as below.
- Every reserved admin scope (\`qauth:admin:*\`) is a dangerous scope at the authorization
  endpoint too: a code for one needs a sign-in inside the realm's step-up window
  (\`signIn.stepUp.freshSignInSeconds\`, two minutes by default), unless the client's
  environment profile is \`development\`, and no first-party client's administrative consent
  covers it ([Hosted UI](/integrate/hosted-ui/#a-first-party-client)). The admin API's own check
  holds whatever the client's profile.
- The passkey approval of each operation comes on top of it.

## Two-admin approval

Every security operation recommends a second admin's approval: the OpenAPI document marks each
one \`x-qauth-two-admin: recommended\`. A realm makes the second admin mandatory for the operations its
\`admin.twoAdminMandatoryOperations\` policy lists
([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/), Decision 7).

- A human requester's own fresh step-up is the first approval. Where the second is mandatory, a
  different, eligible admin gives it.
- The rule protects itself. While the realm's list is not empty, the operations marked
  self-protecting below (creating an admin, granting or removing an admin role, changing what a
  custom role gives, changing an admin's credentials, identifier or contact address, deleting an
  upstream identity provider, whose linked accounts may be admins', and an import that can rewrite
  the list) need a second admin too. So does a change of an upstream identity provider that unlinks
  accounts (\`unlinkCredentials\`), a change of a client that holds a \`qauth:admin:*\` scope or gets
  one (\`clients.update\`), and every change to the list but an
  addition: one admin alone can add an operation to it, never remove one, replace the list or
  empty it. On the operator realm, whose admins administer every realm, a self-protecting
  operation needs a second admin while any realm's list is not empty. The operations that change
  an account's credentials refuse an admin's account, whose credentials change only through
  \`admins.credentials.update\`. The registry refuses a reserved self-protecting operation
  registered without the flag.
- An approver is eligible only when all of these hold:
  1. It is a different human account from the requester. A service account never approves.
  2. It held a live grant that gives \`approvals.approve\` on the realm before the request was
     filed.
  3. In the 7 days before the request it was not created and not granted a role, and its
     credentials, identifier and contact address did not change, whoever changed them. The 7 days
     are a constant. The automatic password disable of
     [ADR-017](/reference/records/adr/017-first-party-login/) Decision 7 is not such a change.
  4. The credential it approves with is not registered to the requester's account, did not give
     the same request an earlier approval, and is not registered to an account that did.
- Filing an approval answers \`twoAdmin\` (\`recommended\` or \`mandatory\`) and
  \`eligibleApprovers\`, the other admins that could give the second approval now.
- An approval counts only while the passkey it was given with is registered to its account. Once
  that passkey is removed or disabled, the call answers 403 \`approval_required\`.
- An approval filed for one approval does not approve a call the realm has since made mandatory:
  the call answers 403 \`approval_required\`, and the client files again.
- Both approvals land in the admin events, each with the credential that gave it and the account
  that made its approver an admin, the creator of its oldest grant that gives
  \`approvals.approve\` (\`null\` for one no account granted). The rule binds accounts, not
  people: one person who set up two admin accounts before any operation was mandatory can still
  meet it, and that column shows it.

### When no admin can approve

Where the realm requires a second admin and no other admin is eligible, filing the approval, and
the call without one, answer 409 \`approval_unavailable\`: nothing is filed and nothing runs. The
rule fails closed. The ways out:

1. Another admin of the realm, or of the operator realm with a grant on every realm, who meets the
   rules above approves. Its \`eligibleApprovers\` count says whether one exists.
2. An admin that changed its own credentials, identifier or contact address, or was created or
   granted a role, approves again 7 days after the change.
3. Whoever holds the host, the database credentials and the KEK enrols a new admin with the
   break-glass CLI, which records the operating-system user and sends a critical security event.
   The new admin approves 7 days after its enrolment; until then the operation still fails
   closed. See [Break-glass](/operate/break-glass/)
   ([#602](https://github.com/qauth-labs/qauth/issues/602)).

The list itself cannot be shortened by one admin, so a realm that made an operation mandatory and
has one admin left keeps the rule until a second is eligible.

### Unattended account deletion

A relying party that closes a person's account on its own side deletes the account on its realm the
moment the person confirms, as a service account. Had a human to approve each deletion, the account
would stay alive and signed in until one did. So one security operation can run with no approval
([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/), Decision 7,
amended 2026-11-16): \`users.delete\`, called by a service account that holds the built-in role
\`account-closer\` on the realm it acts on
([Account closing at a relying party](/operate/account-closing/)).

- The operator grants it on the host, with the \`service-accounts\` command, on one named realm.
  The command refuses it on every realm, and a grant on every realm written another way lets
  nothing run unattended.
- Only a service account runs unattended, and only one whose client the operator made: a person
  who holds the role, and a service account whose client registered itself, need an approval for
  every deletion.
- The two-admin rule still binds it. Where the realm lists \`users.delete\` in
  \`admin.twoAdminMandatoryOperations\`, the grant stands in for nothing, and the deletion needs
  every approval the rule asks. One admin can always add it to the list, so a realm's admins can
  switch the unattended deletion off; removing it again takes two.
- Everything else of the call holds: the permission check, \`If-Match\`, the refusal of a service
  account's account and an admin's, the audit row, which names the service account and records no
  approval, and the admin events, whose actor is the service account's client.
- Every other security operation runs only with its approval, whoever holds the role.

## Operations

${operationSection(registry.all)}

## Reserved operations

Other areas register the operations below, and the Registered column says which are registered.
When one is registered, the registry refuses it unless it is a security operation that carries at
least the effects listed, and refuses an id that differs from one only in case. An operation may
carry more effects. Only an operation marked "per request" may decide per request what it needs,
with \`classify\`, and it lists every effect it may have; every other one needs its declaration on
every request. Each entry is listed under each of its effects. The table lives in
\`${RESERVED_PATH}\`.

${reservedSection(registry)}
${gaps.length === 0 ? '' : `\nNo operation is reserved yet for ${codeList(gaps)}.\n`}
### Security cases

An operation marked "per request" must meet its entry's security cases: at boot, the registry
runs its \`classify\` on each case and refuses the operation when a case gets less than the
effects listed (it is then a \`security\` request), or fails closed because \`classify\` does
not understand it. So a \`classify\` that answers \`write\` for every request cannot take the
reservation. The change that registers the operation writes the cases in the representation it
ships, and may add cases but never drop one or lower its effects.

${vectorSection(registry)}

## Stability

The effect tags and the operation ids will be part of the admin API's contract. Like every
QAuth-defined identifier, they are promised from 1.0.0 on
([ADR-018 §5](/reference/records/adr/018-1-0-scope-and-stability/)); until then a release may still
rename one, and says so in its changelog. A reserved entry may be renamed by the change that
registers its operation, but never weakened.
`;
}
