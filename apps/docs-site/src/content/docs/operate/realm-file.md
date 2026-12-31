---
title: Realm files from the command line
description: Export a realm as a realm file, see what a changed file would do, and import it with the qauth command line, from a laptop or from a CI job, as a service account of the admin API.
sidebar:
  order: 16
lastVerified: '2026-12-31'
---

The `qauth` command line keeps a realm's configuration in a file you can
review: it exports a realm as a [realm file](/reference/realm-file/), shows
what importing a changed file would do, and imports it. It also checks a
client's metadata document ([below](#check-a-client-metadata-document)), and
makes a realm file from a Keycloak export ([below](#convert-a-keycloak-realm)).

It is a client of the admin API like any other. Every call is authorized,
approved and audited as another caller's would be: the CLI holds no key of
QAuth's, gets no right an admin token does not carry, and cannot approve
anything. It signs in as a [service account](/operate/service-accounts/),
with the service account's private key on a laptop, or with a CI platform's
workload token in a CI job ([CI token exchange](/operate/ci-token-exchange/)).

## Install it

The CLI is one file, `qauth.cjs`, that Node.js 26 runs alone, with nothing to
install beside it. Each release from 0.4.0 on attaches it to its page, with
its SHA-256 in `qauth.cjs.sha256`. Take the version your server runs, for
example `0.4.0`:

```bash
version=0.4.0
gh release download "v$version" --repo qauth-labs/qauth \
  --pattern 'qauth.cjs' --pattern 'qauth.cjs.sha256'
sha256sum --check qauth.cjs.sha256
```

Then check who built it. The digest beside the file proves only that the
download is whole; the provenance proves that the release workflow built it
from that tag. Use `gh` 2.97.0 or later: older versions have flaws in this
check. For the example above:

```bash
gh attestation verify qauth.cjs \
  --repo qauth-labs/qauth \
  --signer-workflow qauth-labs/qauth/.github/workflows/release-npm.yml \
  --source-ref "refs/tags/v$version" \
  --deny-self-hosted-runners
```

Put it on your `PATH` as `qauth`, or run it as `node qauth.cjs`:

```console
$ install -m 755 qauth.cjs ~/.local/bin/qauth
$ qauth --version
0.4.0
```

It is not published on npm.

### Build it from source

For a commit that is not a release, build the file from the source your server
runs, with Node.js 26 and pnpm:

```console
pnpm install --frozen-lockfile
pnpm nx build cli
node dist/apps/cli/qauth.js --help
```

Copy `dist/apps/cli/qauth.js` where you run it. `qauth --version` says
`0.0.0` for such a build.

## Connect it

Each setting comes from a flag or, without it, from an environment variable:

| Flag          | Environment            | What it is                                                                                                           |
| ------------- | ---------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `--admin-url` | `QAUTH_ADMIN_URL`      | The admin listener's URL, as its `ADMIN_API_BASE_URL` names it.                                                      |
| `--issuer`    | `QAUTH_ISSUER`         | The operator realm's issuer. The CLI reads its discovery document for the token endpoint.                            |
| `--key-file`  | `QAUTH_KEY_FILE`       | The service account's private key, a JSON Web Key.                                                                   |
| `--client-id` | `QAUTH_CLIENT_ID`      | The service account's `client_id`, with a key file.                                                                  |
| —             | `QAUTH_WORKLOAD_TOKEN` | A CI platform's workload token, exchanged once. Only from the environment: a process's arguments are seen by others. |

Give one credential: a key file with its `client_id`, or a workload token.

- Both URLs must be `https`, or plain `http` to this machine (`localhost`,
  `127.0.0.1`, `[::1]`): a token travels over TLS. A redirect is refused, and
  the discovery document must name the issuer exactly as given.
- Each run makes a new DPoP key (EC P-256) and keeps it in memory. The token
  it gets is bound to that key, and each call carries a fresh proof of it
  (RFC 9449).
- `export` and `diff` ask for `qauth:admin:read`; `import` asks for
  `qauth:admin:read`, `qauth:admin:write` and `qauth:admin:security`. The
  token carries those the service account's grants reach, and the admin API
  decides each call by them.
- With a key file, the CLI asks for a new token when its token runs out.
  A workload token is exchanged once: when the admin token it gave runs out,
  run the command again with a new workload token.

## The service account's key file

The key file holds the service account's private key, as a JWK or as a JWK
Set with that one key. Its public half is what the service account's client
lists. The CLI signs a client assertion with it for each token (RFC 7523,
`private_key_jwt`) and sends only the signature.

- The key's `alg` names its algorithm. Without one, its type decides: EC
  P-256 `ES256`, P-384 `ES384`, P-521 `ES512`, Ed25519 `EdDSA`, RSA `RS256`.
- Its `kid`, when it has one, goes in each assertion's header, so the server
  picks the right key from the client's set.
- Keep the file readable by its owner alone. The CLI warns when other users
  of the machine can read it, and no message of the CLI ever quotes it.

To make a key pair, keep the private half and print the public JWK Set:

```console
node -e '
const { generateKeyPairSync } = require("node:crypto");
const { writeFileSync } = require("node:fs");
const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const kid = "realm-admin-1";
writeFileSync("realm-admin.key.json",
  JSON.stringify({ ...privateKey.export({ format: "jwk" }), alg: "ES256", kid }),
  { mode: 0o600 });
console.log(JSON.stringify({ keys: [{ ...publicKey.export({ format: "jwk" }), alg: "ES256", kid }] }));
' > realm-admin.jwks.json
```

Then create the service account on a host that holds the database
credentials, with that public set and the grants it needs on the realms you
manage ([Create one](/operate/service-accounts/#create-one)): `viewer` for
`export` and `diff`, `editor` to import display-only changes, and
`security-admin` to file imports with a security change.

## From a laptop

Export the realm, change the file, see the plan, then import it:

```console
export QAUTH_ADMIN_URL=https://admin.internal.example.com
export QAUTH_ISSUER=https://auth.example.com
export QAUTH_CLIENT_ID=realm-admin
export QAUTH_KEY_FILE=~/.config/qauth/realm-admin.key.json
REALM=0190f1d2-6a3b-7c4d-8e5f-a6b7c8d9e0f1

qauth realm export --realm $REALM --out acme.realm.json
# edit acme.realm.json, and commit it where it is reviewed
qauth realm diff --realm $REALM --file acme.realm.json
qauth realm import --realm $REALM --file acme.realm.json
```

`export` writes the realm file as the admin API answers it
([The export](/reference/realm-file/#the-export)), to standard output or to
`--out`. It holds no secret, and two exports of the same state are the same
bytes.

`diff` sends the file to the admin API's dry run and prints the plan; it
applies nothing ([The import plan](/reference/realm-file/#the-import-plan)).
The plan's head names its digest and what applying it needs. Each change
line starts with `!` when it loosens, then `+` for an item created, `-` for
one deleted, `~` for a field changed, and ends with its direction, its class
and its effects in brackets:

```text
Import plan for realm 0190f1d2-6a3b-7c4d-8e5f-a6b7c8d9e0f1
Base: policies version 7; prune: no, items the file leaves out stay
Digest: 3K5mQ…
Needs: write, with no approval; scopes …; permissions …
1 change: 0 loosening (marked !), 0 tightening, 1 neutral

clients (1)
  ~ portal name: "Portal" → "Customer portal"  [neutral; write]
```

A change that adds a redirect URI would read
`! ~ portal redirect_uris: [...] → [...]  [loosening; security: ...]`, and
make the whole plan a security change.

- `--prune` plans deleting what the realm has and the file leaves out;
  without it nothing is deleted.
- `--json` prints the plan exactly as the admin API answers it.
- `--exit-code` exits 4 when the realm differs from the file: when the plan has
  a change, or when the realm has an item that the file leaves out
  ([below](#what-only-the-realm-has)).
- `--partial` says that the file describes only a part of the realm. With
  `--exit-code`, an item that the file leaves out is still printed and no longer
  counted. A change counts as before.

`import` runs the same dry run, prints the plan, then applies exactly that
plan, naming its digest. When the realm changed between the two, nothing is
applied (`plan_changed`): run the import again to plan against the realm as
it stands. A plan with no change applies nothing.

`diff` and `import` exit 1, and name each problem and its place in the file,
when the file asks for something that the admin API would not store with a call
of its own:

- a client with more than 50 scopes or 50 redirect URIs, or with a scope that is
  no scope token, such as one with a space in it;
- a resource whose `access_token_signing_alg` the realm holds no active key of.
  The message names the key and the command that makes it. Create the key
  ([Keys](/operate/keys/#access-tokens-for-a-resource-that-verifies-rsa-only)),
  wait a minute for every process to read it, and run the import again.

Only what the import would write is checked, so a client that is past a limit
already can still be renamed. The seed command on the host
(`db:seed-oauth-clients`) reads the same file and checks neither
([the limits](/reference/realm-file/#the-limits-an-import-is-held-to)).

### What only the realm has

A client that somebody added by hand is in the realm and not in the file. An
import without `--prune` leaves it there, so it is no change of the plan. `diff`
and `import` name every such item under a heading of its own, by its section and
its key:

```text
No change, but the realm has items that the file leaves out.

Only in the realm: the file leaves these out, and they stay (1)
  clients: reports
```

These are exactly the items that `--prune` would delete. With `--prune` each is
a change of the plan, and the list is not there.

- A section that the file does not have says nothing about the realm: a file with
  no `clients` names no client.
- The roles and mappers of a client that is named are not named themselves, since
  they would go with it.

**A green check says nothing about what no realm file describes.** `diff` never
names:

- a client that a developer owns, that registered itself or that a metadata
  document describes (CIMD), the system client, and a client that no operator
  provisioned, such as a row written to the database by hand;
- the client of a [service account](/operate/service-accounts/);
- a resource server that a developer registered;
- an identity provider whose stored settings this release cannot read.

Nor does it see a changed text of a system scope, such as `openid`, that the file
leaves out: list the scope in the file to check it. The realm's admin audit log
has every change that somebody made through the admin API.

`diff --exit-code` counts these items since 0.4.2, and needs a server that
reports them. Against an older server it says on standard error that the server
does not, and counts the changes alone.

### When the import needs an approval

A plan of neutral client fields, such as a client's `name`, is a write and
applies at once. A plan with a security change needs a human admin's
approval, since a service account never approves
([Security operations need a human](/operate/service-accounts/#security-operations-need-a-human)):

1. The CLI files the approval for exactly this apply, prints its id and the
   approval page's URL, and exits 3.
2. A human admin who may approve on the realm opens the page, reads the plan
   and approves with a fresh passkey; a second, different admin too where
   the realm makes one mandatory.
3. Run the import again with `--approval <id>`. The approval binds to the
   apply's body, so it holds for the same file and the same plan only.

With `--wait`, the CLI does not exit at step 1: it reads the approval every
five seconds and applies once it is approved. An approval lives five
minutes; when it is declined, withdrawn or expires first, the import exits 1
and applies nothing. `--reason <text>` is shown to the approver, as quoted
text: name the change, the ticket or the commit.

```console
qauth realm import --realm $REALM --file acme.realm.json --wait \
  --reason "Allow the portal's second callback, ticket OPS-532"
```

### Client secrets

A client the import creates that authenticates with a secret
(`client_secret_basic` or `client_secret_post`) gets a new secret. QAuth
stores only its hash, and answers it once. The CLI prints it once, to
standard output, in a labeled block, and writes it to no file:

```text
----- BEGIN QAUTH CLIENT SECRETS -----
client_id: billing
id: 0190f1d3-1a2b-7c3d-9e4f-5a6b7c8d9e0f
client_secret: 9f2c…
----- END QAUTH CLIENT SECRETS -----
```

Put each in your secret store as soon as it is shown: it is never shown
again.

The CLI prints a secret only to a terminal, where it is seen and not kept.
When standard output is not one, such as a pipe or a file, or in a CI job, even
one whose runner gives it a terminal (`CI` or the runner's own variable is set),
an import whose plan creates such a client applies nothing and exits 1,
unless `--print-secrets` says the output may hold a secret. A CI log keeps
what the job prints: create clients that authenticate with a secret from a
laptop, or give the clients a CI job creates `private_key_jwt`, which needs
no secret.

## Split the operator realm

In simple mode the deployment's one realm, the default realm, is also the
operator realm, whose admins administer every realm. `qauth realm split`
creates the operator realm as a realm of its own, on a host of its own, and
moves the operator flag to it, in one transaction of the admin API
(`realms.operator.split`). The former operator realm keeps its host and
issuer; its clients and users do not notice.

```console
qauth realm split --realm $REALM --name operator \
  --new-issuer https://ops.example.com --wait \
  --reason "Give the operator realm a host of its own, ticket OPS-694"
```

- The service account holds `security-admin` on every realm (`security-admin@*`);
  any other is refused (`403`).
- `--realm <id>` names the operator realm as it stands.
- `--name <name>` and `--new-issuer <url>` name the new operator realm and
  its issuer, on a host no realm serves yet. The flag is `--new-issuer`
  because `--issuer` names the issuer the CLI gets its admin token from.
- `--expires-in <minutes>` is how long the enrolment URL works, 1 to 1440;
  the server's default is 60.
- `--wait`, `--approval <id>` and `--reason <text>` work as they do for an
  import ([When the import needs an approval](#when-the-import-needs-an-approval)):
  the split is a security operation, so a human admin approves it, and the
  CLI exits 3 until one has.

The split enrols the new operator realm's first admin, a `security-admin`,
and answers a one-time enrolment URL once. The CLI prints it once, to
standard output, in a labeled block, with the account, the grant, when the
URL expires and the earliest time the admin may approve, which its passkey's
registration moves to seven days after that registration:

```text
----- BEGIN QAUTH ADMIN ENROLMENT -----
account_id: 0190f1d3-…
grant_id: 0190f1d3-…
role: security-admin
expires_at: 2026-12-07T11:00:00Z
approves_from: 2026-12-14T10:00:00Z
url: https://ops.example.com/…
----- END QAUTH ADMIN ENROLMENT -----
```

Open the URL in the browser of the admin it enrols. As with client secrets,
the CLI prints it only to a terminal: when standard output is not one, or in a CI job, the
split sends nothing and exits 1, unless `--print-secrets` says the output
may hold a secret.

The CLI also prints the admin grants the split revoked and the service
accounts of the former operator realm it stopped, the one that ran the
command among them. They are refused from then on: create them again in the
new operator realm with the host's
[`service-accounts create`](/operate/service-accounts/) command, and point
`--issuer` (`QAUTH_ISSUER`) at the new operator realm's issuer.

## Check a client metadata document

`qauth cimd validate <url>` says what QAuth would make of the Client ID
Metadata Document (CIMD) at a URL, the URL an MCP client sends as its
`client_id`: the verdict, then every finding with how to fix it, as the
developer portal's **Validate CIMD** page shows them. It prints what it
found, never the document, and exits 1 when a finding is an error, so a CI
job that publishes a document can check it first.

```console
qauth cimd validate https://app.example.com/oauth/client.json
qauth cimd validate https://app.example.com/oauth/client.json --realm 018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f
```

- Without `--realm` it needs no server: it checks the URL, fetches the
  document itself and runs the document's rules, the same ones the server
  runs. No realm's CIMD policy is applied (its switch, trust policy, allow
  and deny lists), and the output says so. Nor is the deployment's
  `REDIRECT_URI_CUSTOM_SCHEMES`: a redirect URI on a bare custom scheme such
  as `myapp:/callback` is an error here even where the server takes it, so
  validate such a document with `--realm`. Like the server, it fetches
  nothing from an address that is not public, follows no redirect, and gives
  up after five seconds or 64 KiB.
- With `--realm`, the admin API validates it against that realm
  (`cimd.validate`, `clients.read`, `qauth:admin:read`): the realm's policy
  and the fetch through the server's egress client too, exactly as
  authorization would. It connects as every command does, above.

`--json` prints the verdict and the findings as JSON, with `"policy":
"realm"` or `"none"`.

## Convert a Keycloak realm

`qauth migrate keycloak <export>` turns an export of a Keycloak 24, 25 or 26
realm into a realm file, a file of its people and a report. It works offline: it
calls neither Keycloak nor QAuth. For the whole move, step by step, see
[Migrating from Keycloak](/operate/keycloak-migration/), which also has
[a table of what becomes of each setting](/operate/keycloak-migration/#what-becomes-of-each-setting).

```console
kc.sh export --dir export --realm acme --users same_file
qauth migrate keycloak export --realm acme --out acme-migration --strict
```

- `<export>` is a file, or the directory `kc.sh export` wrote, with users in
  any `--users` strategy. A partial export of the admin console is read too:
  it has no users and its secrets are masked, which the report says.
- `--realm <name>` names the Keycloak realm to convert.
- `--out <dir>` receives the files below. The command never replaces a
  file: when one of them is there already, it writes nothing and exits 1.
- `--new-ids` gives each person a new id: see [People](#people).
- `--keycloak-max-padding-length <n>` is for a Keycloak whose PBKDF2 providers
  pad a password, as in FIPS mode: see [People](#people).
- `--strict` exits 5 when the report has an `unsupported` or a
  `needs-operator` line. The files are written all the same.

| File          | What it holds                                                                                                                                                                                                                           |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `realm.json`  | The realm file: the realm's `policies`, `scopes`, `clients`, `mappers`, `roles`, `groups` and `identityProviders`. It states every policy, QAuth's default where the export has none.                                                   |
| `users.jsonl` | The people QAuth can import, for [`db:import-users`](/operate/importing-users/), with the hashes of their passwords and the keys of their authenticator apps. Only you can read the file. It is not written when there is nobody in it. |
| `report.md`   | One line for each element of the export, with the realm's lines first and then each client's, to hand to its owner.                                                                                                                     |
| `report.json` | The same report for a program, as `urn:qauth:keycloak-migration-report:v1-rc.0`.                                                                                                                                                        |

Each line of the report has a status:

| Status           | Meaning                                                                                              |
| ---------------- | ---------------------------------------------------------------------------------------------------- |
| `mapped`         | Carried over, to `realm.json` or to `users.jsonl`.                                                   |
| `changed`        | Carried over, but it works differently. The line says how.                                           |
| `dropped`        | Not carried over, on purpose. The line says why.                                                     |
| `unsupported`    | QAuth or the converter cannot carry it over. The line names the issue that adds it, if there is one. |
| `needs-secret`   | A secret. The line names it, never its value: set a new one, or the export's, in QAuth.              |
| `needs-operator` | Something to decide or do before the realm works as it did.                                          |

Four things surprise people most:

- QAuth compares redirect URIs exactly, so a wildcard such as
  `https://app.example.com/*` is refused. Name each URI in Keycloak and
  convert again, or add them to the client's entry. A client left with no way
  to get a token is not in the file at all.
- Keycloak puts a client's default client scopes in its tokens without a
  request. QAuth grants only what an app asks for, so each app must now name
  them in `scope`. The client's part of the report lists them.
- Keycloak's own client scope `roles` puts every role in each access token, as
  `realm_access` and `resource_access`. QAuth puts a role in a token only when
  a [mapper](/reference/token-mappers/) does, and the converter adds none for
  that scope. An API that reads those claims needs a `role` mapper, in
  `mappers` of `realm.json`.
- Keycloak's sign-in flows are not converted, and `realm.json` sets
  `signIn.mfa` to `off`. If the realm asks people for a second factor, the
  report says so: set `signIn.mfa` to `required` before the import.

An export holds client secrets, passwords' hashes, the keys of authenticator apps
and private keys in clear. The hashes and the apps' keys are in `users.jsonl` too. None of these secrets reaches `realm.json` or
the report. A secret somebody wrote in a text of their own, such as a group's
attribute, is found only when the export also holds it as a secret or its name
says so. Keep the export and `users.jsonl` off your repository, and delete both
when the migration is done.

Then read what the import would change with `qauth realm diff`, and import the
file as [any other](#from-a-laptop). A client with more than 50 redirect URIs or
scopes is refused until you shorten its list. An approval shows at most 50 lines, so the
import of a larger realm is refused until you make it in parts. Give each part a
file of its own: the `policies` first, then the `clients`, then the `scopes`,
then the `roles`, then the `groups`, then the `mappers`, then the
`identityProviders`, since a client role needs its client, a group needs its roles,
a mapper needs its client or its scope, and a provider's mapper needs its profile
field. Some twenty clients or groups fill an approval, so split a longer section
over several files too.

**Import a converted file without `--prune`.** That deletes what the realm has
and the file leaves out, with a group's members and a role's holders. A
converted file leaves out whatever the report says is not in it, and a part
leaves out what the other parts hold.

### Roles and groups

A realm role and a client role keep their names, and a client role keeps its
client. QAuth has no composite roles and no group tree, so the converter takes
both apart in a way that leaves everyone the roles they have in Keycloak:

- **A composite role becomes a plain role.** A group that carries it carries
  every role within it too, at any depth. The report names those roles.
- **The default roles become the group `default-roles`.** QAuth's defaults are
  groups: every new account joins this one. Keycloak's `defaultGroups` are
  default groups too, and so is each group above one.
- **A group is named by its path,** with a `:` for each `/`, since a group's
  name in QAuth holds no `/`: `/staff/admins` becomes `staff:admins`. Keycloak's
  group mapper puts `/staff/admins` in a token by default, so **an app that
  checks a group's name must learn the new one**. Being in `staff:admins` does
  not put anyone in `staff`, so whoever is in a subgroup must be in every group
  on its path.
- **A group's attributes are copied** when they have one value. Read them
  before the import: whoever may read the group sees them.

Each person's record in `users.jsonl` names their roles and groups in the same
way: the roles within each composite role, and every group on the path of each
group. So [`db:import-users`](/operate/importing-users/) leaves everyone what they
had, and nobody in a default group they were not in. **Import the roles and groups
before the people:** the import gives only those the realm has. Every other
account made after the import joins the default groups.

What does not come along has a `needs-operator` line, which says what to do: a
name QAuth does not take, two groups that come to one name, a role of a client
that is not in the file, an attribute with several values or a name that says it
is a secret, and a group that comes to more than 100 roles. So has a group with
a value too long for an approval, some 1000 characters: about 25 to 40 roles.
The server refuses the import until you shorten it in the file.

The roles that administer Keycloak itself, such as `realm-management`'s, are
left out: give your admins their roles in QAuth's admin console.

### People

`users.jsonl` has a record for each person QAuth can import: the address,
whether Keycloak verified it, the first and last name, the password's hash,
whether the account is disabled, and [what else they have](#what-else-people-have).
Import it on the server host with
[`db:import-users`](/operate/importing-users/#run-it), once `realm.json` is
imported and the realm has the identity providers the people sign in with. Run it
with `--dry-run` first: its report lists what the realm still lacks for them.

**Each person keeps the id they have in Keycloak,** which becomes their `sub` in
QAuth. So an app that knows people by issuer and `sub` changes the issuer alone.
With `--new-ids` each person gets a new id, and the report of `db:import-users`
maps the old one to it. An id that is not a UUID in lower case cannot be kept,
and its person gets a new one too: the report has a line for them.

| Hash in Keycloak                                                      | In QAuth                                                                                                                                                             |
| --------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `argon2`, of type `id` and version `1.3`: Keycloak's default since 25 | Imported, unless it costs more than [the import takes](/operate/importing-users/#the-file). The person signs in with the password they have.                         |
| `pbkdf2-sha512`, `pbkdf2-sha256` and `pbkdf2`: the defaults before 25 | Imported, if it has 10000 to 2000000 iterations. [The person's first sign-in](/operate/importing-users/#the-first-sign-in-replaces-a-weaker-hash) replaces the hash. |
| Any other                                                             | Not in the file.                                                                                                                                                     |

In FIPS mode Keycloak may pad a password before PBKDF2 hashes it, up to the
`max-padding-length` of the hash provider. An export does not say so. If yours
does, give that length with `--keycloak-max-padding-length`: without it no
padded password would match its hash.

Some people cannot be in the file. The report has a line for each, by their id
in Keycloak and never by name:

- nobody signs in to QAuth without an email address, so whoever has none is left
  out;
- an address is one account in QAuth, so everyone who shares one is left out
  (`duplicateEmailsAllowed`);
- the people of a directory (LDAP, Kerberos) have their password there;
- whoever has neither a password QAuth takes nor a link to an identity provider
  that carries over has no way to sign in.

Such a person can get an
[invitation](/operate/accounts/#manage-accounts-through-the-admin-api) instead.
Service accounts are not people: each is its client.

### What else people have

The report has one line for each kind of thing, with the number of people who
have it, and names nobody.

| In Keycloak                                                                                                                               | In QAuth                                                                                                                                                                                                                                                                                                                                                                                                            |
| ----------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| An authenticator app with time-based codes, `HmacSHA1`, 6 digits and 30 seconds, whose key has 20 bytes: what Keycloak sets up by default | The person keeps the app. Of several, the first that fits. The import then needs the server's [key-encryption key](/operate/importing-users/#authenticator-apps).                                                                                                                                                                                                                                                   |
| An authenticator app with other parameters, or a security key asked for after the password (`webauthn`)                                   | Not carried over. Whoever has a password must set up a second factor at the next sign-in. **Until then the password alone signs them in**, so ask them to do it soon.                                                                                                                                                                                                                                               |
| A link to an identity provider of the type `oidc`, `keycloak-oidc`, `google`, `linkedin-openid-connect` or `gitlab`                       | The person signs in through that provider, to the same account, also without a password. The realm needs the provider first, with the alias the report names: Keycloak's own, in lower case and with `_` for every character that is not a letter or a digit. The report also names a provider without an issuer in Keycloak, which you must compare yourself, and one with several, whose links do not carry over. |
| A link to any other provider, such as a SAML one                                                                                          | Not carried over. Keycloak does not keep the person's `sub` there.                                                                                                                                                                                                                                                                                                                                                  |
| Required actions                                                                                                                          | `UPDATE_PASSWORD`, `CONFIGURE_TOTP`, `webauthn-register`, `webauthn-register-passwordless` and `UPDATE_PROFILE` become [QAuth's own](/operate/importing-users/#required-actions). `VERIFY_EMAIL` leaves the address unverified. The report counts the others.                                                                                                                                                       |
| Roles and groups                                                                                                                          | As in [Roles and groups](#roles-and-groups).                                                                                                                                                                                                                                                                                                                                                                        |
| An attribute with one value                                                                                                               | A value of a profile field. The report names it, since a field's name has no `_`: `costCenter` for `cost_center`. `realm.json` has a field only for an attribute that a mapper reads. For each other one you want to keep, add a field with the name the report gives to `policies.userProfile.fields`.                                                                                                             |
| Passkeys, recovery codes and client consents                                                                                              | Not carried over.                                                                                                                                                                                                                                                                                                                                                                                                   |

### Identity providers

A provider of the type `oidc` or `keycloak-oidc` becomes an entry of
[`identityProviders`](/reference/realm-file/#identityproviders), with its issuer,
client id, scopes, name, place and the mappers that copy a claim to an attribute.
Its alias is Keycloak's in lower case, with `_` for every character that is not a
letter or a digit. QAuth takes the provider's addresses from its discovery document.

- **The client secret stays in the export.** Set it on the realm after the import:
  until then nobody can sign in through the provider.
- **The redirect URI is a new one.** The report gives it for each provider, and you
  register it there beside Keycloak's.
- **The verified switch** (`marks_verified`) is Keycloak's `trustEmail`.
- **A provider is written turned off** when Keycloak may keep people out by a rule
  that QAuth does not have: one that people only link (`linkOnly`), one that takes
  only people with a certain claim (`filteredByClaim`), one of an organization, and
  one with a flow of your own at the first sign-in or after each one. Its lines say
  what to check before you turn it on. The report has them for a provider that is
  not in the file too.
- **Without an issuer it stays out,** since QAuth always checks who made an ID token,
  and so does one with several issuers, one at a private address, or one that takes a
  `client_secret_jwt`.
- **The links of its people stay behind** when a mapper of the provider writes another
  id over the `sub` (`BROKER_ID`): QAuth knows a person by the `sub` alone.
- Google, Microsoft, Apple and GitHub have
  [plugins](/operate/images/#qauths-provider-plugins), whose settings are in no realm
  file. SAML and every other type is reported and not converted.

| Mapper in Keycloak                                  | In `realm.json`                                                                                                                                                                                                                                                      |
| --------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Attribute importer                                  | A mapper of the provider, and the profile field it writes in the policies' `userProfile.fields`. QAuth keeps the value beside the one an admin entered, with the provider as its source, and [no token has it](/reference/token-mappers/#identity-provider-mappers). |
| Role, group, hardcoded role and hardcoded group     | None: roles and groups come from QAuth's own records alone. The people of the export keep theirs, and a sign-in neither gives nor takes one.                                                                                                                         |
| Hardcoded attribute, session note and any other one | None. The report says why.                                                                                                                                                                                                                                           |

[Migrating from Keycloak](/operate/keycloak-migration/#6-connect-the-identity-providers)
has the steps.

### Client scopes and protocol mappers

`openid`, `profile`, `email` and `offline_access` are scopes of every realm, so
the file has no entry for them unless you changed their consent text. `address`,
`phone` and your own client scopes become entries of `scopes`: each with its
consent text, in English and in the realm's default locale, and open to the
clients that had it as a default or an optional scope. A scope is left out, and
the report says why, when Keycloak gives it only to people with a role, since
QAuth has no such rule, when QAuth does not take its name, or when no client of
the file has it.

A scope that some fifty clients or more have holds a list too long for an
approval. The report says so, and the server refuses the import until you
shorten the scope's `clients` in the file.

A protocol mapper becomes a [token mapper](/reference/token-mappers/) of the
same client or scope:

| In Keycloak                                                                                                    | In `realm.json`                                                                                                                                                                                                                                                                                                                       |
| -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| User attribute, user property                                                                                  | An `attribute` mapper, and the profile field it reads in the policies' `userProfile.fields`, which only an admin edits. One for a user name, an address or another value QAuth keeps elsewhere is reported.                                                                                                                           |
| Group membership                                                                                               | A `group` mapper. It writes the group's name in QAuth, the path with `:` for each `/`: `/staff/admins` becomes `staff:admins`. A person in a group within another is in both in QAuth, and the claim has both, so what lets in `staff` lets in `staff:admins` too. It has `default-roles` as well, the group every new account joins. |
| User realm role, user client role                                                                              | A `role` mapper. When `fullScopeAllowed` is off, Keycloak writes only some of the roles and QAuth would write them all, so the mapper is reported instead.                                                                                                                                                                            |
| Hardcoded claim                                                                                                | A `constant` mapper.                                                                                                                                                                                                                                                                                                                  |
| Audience                                                                                                       | None: QAuth adds only an API that the realm registers. Register it in `resources`, then add an `audience` mapper.                                                                                                                                                                                                                     |
| Script, and any other type                                                                                     | None. QAuth runs no script where it signs tokens.                                                                                                                                                                                                                                                                                     |
| Any mapper that writes a claim [QAuth keeps for itself](/reference/token-mappers/#the-claims-no-mapper-writes) | None: `sub`, `name`, `email`, `email_verified` and the others hold what QAuth gives, or are left out.                                                                                                                                                                                                                                 |

A client with lightweight access tokens gets in its access token only the claims
that Keycloak put in the lightweight one. QAuth's answer about a token
([introspection](/integrate/api-reference/)) holds no claim of a mapper, so an
API that asks there does not get one.

Before the import, run each mapper for a person you know with the
[dry run](/reference/token-mappers/#managing-mappers), and compare the claims
with a token of Keycloak.

## Exit codes

| Code | Meaning                                                                                                                                                                                                                                                                                                          |
| ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0    | Done: the export written, the plan shown, the import or the split applied.                                                                                                                                                                                                                                       |
| 1    | An error: refused by the server, unreachable, declined or expired approval; for `cimd validate`, a finding that is an error.                                                                                                                                                                                     |
| 2    | A usage error: a missing or malformed flag. The command's usage follows.                                                                                                                                                                                                                                         |
| 3    | An approval is needed: its URL is printed, and nothing was applied.                                                                                                                                                                                                                                              |
| 4    | `diff --exit-code`: the realm differs from the file. The plan has a change, or the realm has an item that the file leaves out, which `--partial` does not count. `check-authority-tree --exit-code`: a client has a setting to change first ([Clients](/operate/clients/#agent-clients-and-the-authority-tree)). |
| 5    | `migrate keycloak --strict` wrote its files, and the report has an `unsupported` or a `needs-operator` line.                                                                                                                                                                                                     |

## In a CI job

A CI job needs no key: it exchanges its CI platform's workload token for the
service account's admin token
([CI token exchange](/operate/ci-token-exchange/)). Before the first run:

- the service account exists, with the grants the job needs on the realm
  ([Create one](/operate/service-accounts/#create-one));
- the operator realm's `admin.workloadIssuers` maps the job's workload
  tokens to it ([Add a workload issuer](/operate/ci-token-exchange/#add-a-workload-issuer)).
  Pin the subject to the protected branch the job runs on: a pull request's
  job gets another subject, and imports nothing.
- The subject names the branch, not the job: every job that runs on that
  branch and may ask for a workload token with the entry's audience gets
  the same subject, whatever started it (a push, a schedule, a comment, a
  manual run or another workflow's end). Let only this job ask for workload
  tokens, and let it run nothing it does not need: download and check the CLI
  in a job that cannot ask for one.

On any CI platform the job is the same two commands, each given a new
workload token in `QAUTH_WORKLOAD_TOKEN`, since each token is exchanged
once:

- on the protected branch, when the file changes:
  `qauth realm import --realm <id> --file <file> --wait`, which waits for
  the approval when the plan needs one;
- on a schedule: `qauth realm diff --realm <id> --file <file> --exit-code`,
  which fails the job with exit code 4 when the realm drifted from the file: an
  item of the file has another value in the realm or is not there, or the realm
  has an item that the file leaves out
  ([what it does not see](#what-only-the-realm-has)).

When the check fails for an item that only the realm has, the job's log names it.
Find out who added it and why. **If it does not belong in the realm, delete it
there.** If it does, do one of these:

- put the item in the file: `qauth realm export` writes its entry;
- leave its whole section out of the file. The check then sees nothing of that
  section, neither a new item nor a changed value;
- pass `--partial`, if the file describes only a part of the realm on purpose.
  The check then no longer fails for an item that somebody adds by hand.

**Example, GitHub Actions:** the realm file is `acme.realm.json` in a
repository `acme/realms`. A push to `main` that changes it imports it, then
checks it; an hourly run only checks it. The import deletes nothing, so the check
after it fails too while the realm has an item that the file leaves out. The job
`cli` downloads the CLI from
its release, checks who built it and cannot ask for a workload token; the job
`realm` can, and runs only the CLI and the platform's own steps. Each step
asks for its own workload token:

```yaml
name: realm
on:
  push:
    branches: [main]
    paths: [acme.realm.json]
  schedule:
    - cron: '17 * * * *'

permissions:
  contents: read

env:
  QAUTH_ADMIN_URL: https://admin.internal.example.com
  QAUTH_ISSUER: https://auth.example.com
  REALM_ID: 0190f1d2-6a3b-7c4d-8e5f-a6b7c8d9e0f1
  # The release your server runs, 0.4.2 or later: in an earlier one the check
  # does not count what only the realm has.
  QAUTH_VERSION: 0.4.2

jobs:
  cli:
    runs-on: ubuntu-latest
    steps:
      - name: Download the CLI and check who built it
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          gh release download "v$QAUTH_VERSION" --repo qauth-labs/qauth --pattern qauth.cjs
          gh attestation verify qauth.cjs \
            --repo qauth-labs/qauth \
            --signer-workflow qauth-labs/qauth/.github/workflows/release-npm.yml \
            --source-ref "refs/tags/v$QAUTH_VERSION" \
            --deny-self-hosted-runners
      - uses: actions/upload-artifact@v4
        with:
          name: qauth-cli
          path: qauth.cjs

  realm:
    needs: cli
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/download-artifact@v4
        with:
          name: qauth-cli
          path: qauth
      - uses: actions/setup-node@v4
        with:
          node-version: 26
      - name: Import the realm file
        if: github.event_name == 'push'
        run: |
          workload_token() {
            curl -sS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
              "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://auth.example.com/ci" | jq -r .value
          }
          QAUTH_WORKLOAD_TOKEN=$(workload_token) node qauth/qauth.cjs \
            realm import --realm "$REALM_ID" --file acme.realm.json --wait \
            --reason "Merged in ${{ github.repository }} at ${{ github.sha }}"
      - name: Check the realm against the file
        run: |
          workload_token() {
            curl -sS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
              "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://auth.example.com/ci" | jq -r .value
          }
          QAUTH_WORKLOAD_TOKEN=$(workload_token) node qauth/qauth.cjs \
            realm diff --realm "$REALM_ID" --file acme.realm.json --exit-code
```

In this example, the entry in `admin.workloadIssuers` names the issuer
`https://token.actions.githubusercontent.com`, the audience
`https://auth.example.com/ci`, the subject
`repo:acme/realms:ref:refs/heads/main` and the service account.

On every platform, an import with a security change prints the approval
page's URL in the job's log and waits for it; a human admin approves it
there, and the job goes on. When no one approves within five minutes, the
job fails and nothing is applied: run it again to file a new approval.

## See also

- [Realm file](/reference/realm-file/) — the format, the export, the import
  plan and how an import is applied.
- [Service accounts](/operate/service-accounts/) — create one, its grants,
  and how its security operations are approved.
- [CI token exchange](/operate/ci-token-exchange/) — a CI job's workload
  token for a service account's admin token.
- [Security operations](/reference/security-operations/) — which admin
  operations need an approval.
