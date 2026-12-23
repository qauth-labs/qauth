---
title: Migrating users
description: How to move password accounts in from another identity provider with db:import-users — which password hashes are taken over and when they are replaced, the file it reads, when an address counts as verified, how an account keeps the sub it had, the report that maps each source subject to its sub, running it again, retiring the hashes that are left, and what to do about everyone else.
sidebar:
  order: 13
lastVerified: '2026-12-23'
---

`db:import-users` brings password accounts from another identity provider into
a realm. People go on signing in with the password they already have: the tool
takes over its hash, **Argon2id** or **PBKDF2**, and the first sign-in replaces
a PBKDF2 hash with Argon2id. It is an operator's command, run on a host
that holds the database credentials, and it writes to the database directly
([ADR-017](/reference/records/adr/017-first-party-login/), Decision 12).

From Keycloak, [`qauth migrate keycloak`](/operate/realm-file/#people) writes
the file for you.

## Who can be imported

| At the source, the person has                                          | What to do                                                                                     |
| ---------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| an email address and a password hashed with **Argon2id** or **PBKDF2** | Import the account.                                                                            |
| a password hashed any other way (bcrypt, scrypt …)                     | They sign in through the old provider, configured as an upstream OpenID Connect provider.      |
| no password (a social or enterprise sign-in)                           | They sign in through that provider, configured as an upstream provider.                        |
| no email address                                                       | They cannot be imported: the address is the [sign-in identifier](/operate/accounts/) in QAuth. |

A hash in another format is never imported. The report lists the record, so
you know who is left.

Whoever must not sign in any more, because the account is disabled, locked or
suspended at the source, gets `"enabled": false` in the record or is left out of
the file. The account is then created disabled, and an admin can
[enable it](/operate/accounts/#disable-or-enable-an-account).

## The file

One JSON object per line (JSON Lines), in UTF-8:

```json
{"email":"ada@example.com","identity_proved":true,"password_hash":"$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQxMjM0NTY$…","source_subject":"24400320"}
{"email":"grace@example.com","identity_proved":false,"password_hash":"$argon2id$v=19$m=7168,t=5,p=1$b3RoZXJzYWx0MTIzNDU$…"}
{"email":"alan@example.com","identity_proved":true,"password_hash":"$pbkdf2-sha256$i=27500$dGhpcmRzYWx0MTIzNDU2$…"}
```

| Member                    | Required | Meaning                                                                                                                                                                                       |
| ------------------------- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `email`                   | yes      | The person's address. It becomes the account's sign-in identifier, in lower case.                                                                                                             |
| `identity_proved`         | yes      | `true` only when the source proved the account's primary identity, for a password account that it confirmed the address. See [Verified or not](#verified-or-not).                             |
| `password_hash`           | yes      | The hash in the PHC string format, exactly as above, with unpadded base64: Argon2id of version 19 with `m`, `t` and `p` in this order, or [PBKDF2](#pbkdf2-hashes).                           |
| `source_subject`          | no       | The account's identifier at the source, its `sub` there, at most 255 characters. Give it: it is how the report maps the old identifier to the new one, and how a rerun recognises an account. |
| `id`                      | no       | The id the account keeps, a UUID in lower case. It becomes the account's `sub`. Without it the account gets a new one. See [Keep the `sub`](#keep-the-sub).                                   |
| `first_name`, `last_name` | no       | The person's names, each one line of at most 255 characters.                                                                                                                                  |
| `enabled`                 | no       | `false` creates the account disabled. Without it the account is enabled.                                                                                                                      |

A member the release does not know fails its record, so nothing in the file is
dropped in silence. An address, a source subject or an id may appear once: the
first well-formed record is taken, and later ones are refused.

The source subject is written into the account's event, which holds neither an
address nor a secret. A record whose `source_subject` is its own `email`, or
looks like a password hash or a token, is therefore refused. When the source
identifies people by their address, leave the member out.

Every sign-in runs the hash with its own parameters, so the import limits what
one may cost. An Argon2id hash has at most 262144 KiB of memory (`m`), 10 passes
(`t`) and 255 lanes (`p`). A PBKDF2 hash has 10000 to 2000000 iterations. Either
has a salt of 8 to 64 bytes and a hash of 16 to 64. A server that holds
hashes above its own `PASSWORD_MEMORY_COST` needs the memory for them
([Docker](/operate/docker/)).

### PBKDF2 hashes

```text
$pbkdf2-sha256$i=<iterations>[,pad=<n>]$<salt>$<hash>
```

| Part            | Meaning                                                                                                                                                                  |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `pbkdf2-sha256` | HMAC with SHA-256. `pbkdf2-sha1` and `pbkdf2-sha512` are taken too.                                                                                                      |
| `i`             | The iterations, 10000 to 2000000.                                                                                                                                        |
| `pad`           | Only when the source pads a password that is too short with U+0000 before it hashes it: the characters it pads to, at most 1024. Leave it out when the source pads none. |
| `<salt>`        | The salt's bytes in standard base64, with no `=` at the end.                                                                                                             |
| `<hash>`        | The derived key's bytes in the same base64. Its length is the key length.                                                                                                |

Most providers store these parts one by one, so the file is a matter of putting
them together. For example, `qauth migrate keycloak` does it for the
[people of a Keycloak realm](/operate/realm-file/#people).

QAuth checks the password against such a hash and never writes one. See
[what happens at the first sign-in](#the-first-sign-in-replaces-a-weaker-hash).

### Keep the `sub`

An app knows a person by the issuer and the `sub`. When the source's `sub` is a
UUID, give it as the record's `id`: the account keeps it, and an app that moves
to QAuth changes the issuer alone. Give it as the `source_subject` too, so that
a rerun and the account's event know it.

An id is never given to a second person. The record is refused, as `id_in_use`,
when:

- an account has the id, in this realm or in any other. So two realms cannot
  both keep the ids of the same people;
- an account of this realm had it and was deleted, as long as the realm keeps an
  event that names it (`retention.adminEventDays` and the other retention
  periods);
- it is the `client_id` of an app of the realm, whose own tokens name it as
  their `sub`.

Take the `id` out of such a record to give the person a new `sub`. When it is a
`client_id`, give the app another `client_id` instead: its own tokens would
still have the `sub` by which your other apps know the person.

### Verified or not

`identity_proved` decides whether the address counts as verified, and nothing
else does. Set it to `true` only for an account whose address the source
confirmed, with a mailed link or code. When you do not know, it is `false`.

An account imported with `false` is an
[unclaimed account](/operate/accounts/#unclaimed-accounts). Its owner signs in
with the old password and, in a realm that requires verified accounts (the
default), enters the code mailed to the address, which claims the account. If
someone proves the mailbox through a registration or a password reset first,
the owner included, the imported account ends, and that person gets a new
account with another `sub`: the report's line for the old one then no longer
applies, and an `id` the record kept is lost.

## The first sign-in replaces a weaker hash

QAuth keeps only hashes, so it can write a stronger one only when the person
types the password. The first time an imported person signs in, their hash is
replaced with an Argon2id one at the server's own cost (`PASSWORD_MEMORY_COST`,
`PASSWORD_TIME_COST` and `PASSWORD_PARALLELISM`) when it is

- a PBKDF2 hash, whatever its iterations, or
- an Argon2id hash with less memory, fewer passes or fewer lanes than the
  server's.

The password stays the same, and so do the address, its proof and the person's
sessions. The account records a
[`user.password_rehashed`](/reference/events/#userpassword_rehashed-v1-rc0)
event with the old format's name and no hash. When two sign-ins come at once,
one replaces the hash. A sign-in whose replacement fails is not refused: the
server logs the failure and tries again at the next one.

The rule is not only for imports: when you raise one of the three settings,
every account's hash follows at its next sign-in.

### Who has not signed in yet

The admin API's [user list and user read](/reference/admin-api/) name the format
of an imported PBKDF2 hash in the credential's `importedHashFormat`, until the
first sign-in replaces it. `null` means there is none. A lighter Argon2id hash
is not shown there.

## Run it

From a checkout of the release you run, with dependencies installed. Connect
as the user that owns the tables, as the migration runner does: the users of
the [service roles](/operate/service-roles/) may not read the events a rerun
looks at. Look first with `--dry-run`, which writes the report and nothing to
the database:

```bash
DATABASE_URL=postgresql://qauth:pw@db:5432/qauth \
  pnpm nx run infra-db:db:import-users -- \
  --realm=<realm name> --file=/secure/users.jsonl --report=/secure/dry-run.jsonl --dry-run
```

Then run it without `--dry-run` and with another `--report` file. In the
auth-server image, the command is `tsx src/import-users.ts` with the same
options, from `/app`.

The tool writes the accounts in batches of 100, each in one transaction. Each
imported account is recorded as a
[`user.imported`](/reference/events/#userimported-v1-rc0) event, an admin event
in the realm's hash chain, with the operating-system user who ran the tool as
the actor. The event holds the source subject and whether the identity was
proved, never the address or the hash.

One import runs in a realm at a time: a second one stops before it writes
anything, and says so. A dry run may run beside it. The lock is a session-level
PostgreSQL advisory lock, so connect to the database itself, not through a
pooler in transaction mode.

It exits `0` when every record is imported, `1` when some were refused or
skipped, `2` on a usage error or while another import runs in the realm (nothing
is written) and `3` when it stopped.
Under `pnpm nx` every failure is `1`: run
`pnpm --dir apps/auth-server exec tsx src/import-users.ts` for the codes.

### Run it again

A record whose account exists is skipped, so the command can be run again with
the same file, after it stopped or with records added or corrected. Name a new
`--report` file each time: a report is never overwritten. An account an earlier
run imported from the same source subject is reported as `already_imported`,
with its `sub`.

**A rerun never changes an account.** A corrected `password_hash` has no effect
on an account that exists, and neither has a corrected name or `enabled`: change
those in the admin console. An `id` that is not the account's `sub` is reported
as `id_differs`. A corrected `identity_proved` has no effect either, and is
reported as `identity_proof_differs`:

- it said `true` and should have said `false`: the address counts as verified,
  although nobody proved it. [Delete the account](/operate/accounts/#delete-an-account).
  The person registers again;
- it said `false` and should have said `true`: the person proves the address at
  the next sign-in, or you [verify the account](/operate/accounts/#verify-an-account).

**A rerun can bring an account back.** An account that was deleted, or that has
another address by now, no longer holds the address in its record. The tool
then knows it only by its source subject, from its `user.imported` event, which
the realm keeps as long as its other admin events (`retention.adminEventDays`,
365 days by default). A record with no `source_subject`, or one whose event is
gone, is imported as a new account, with the password it had at the source and,
if the record says so, a verified address and its old `id`. So run a file again
only while the migration goes on, and keep the first report: once the event is
gone, a rerun no longer reports the account's `sub` either.

## Retire the hashes that are left

Some people never come back. Their PBKDF2 hashes stay in the database, and until
one is gone, a wrong password for its account takes the time that hash needs, not
the time QAuth's own takes: whoever measures it can tell that the account exists.
Once enough people have signed in, end the transition:

```bash
DATABASE_URL=postgresql://qauth:pw@db:5432/qauth \
  pnpm nx run infra-db:db:import-users -- \
  --realm=<realm name> --retire-imported-hashes --dry-run
```

`--dry-run` counts the PBKDF2 hashes of the realm. Without it, each is replaced
with an Argon2id hash that no password matches. Set `PASSWORD_MEMORY_COST`,
`PASSWORD_TIME_COST` and `PASSWORD_PARALLELISM` as the server has them, if you
changed them: the new hash has that cost, so these accounts answer a wrong
password in the same time as every other. The command prints the three first, in a
dry run too. Compare them with the server's: a later run changes no hash that is
retired already.

What it means for these people:

- Their old password no longer signs in. They use "Forgot password" and set a
  new one. This cannot be undone, so tell them first.
- An address the source had proved stays verified, and the reset keeps the
  account with its `sub`.
- An account imported with `identity_proved: false` that nobody has verified is
  still [unclaimed](/operate/accounts/#unclaimed-accounts). A reset ends it and
  makes a new account with another `sub`.
- A reset needs mail. In a deployment that sends none, give each person a
  one-time link through the admin API
  ([Accounts](/operate/accounts/#manage-accounts-through-the-admin-api)).
- Sessions and tokens go on: nobody found the password to be wrong.

Each account is recorded as a
[`user.imported_password_retired`](/reference/events/#userimported_password_retired-v1-rc0)
event, an admin event in the realm's hash chain, with the operating-system user
who ran the tool as the actor. It works in batches of 100, holds the same lock
as an import, and leaves a hash alone that a sign-in or a reset replaced
meanwhile. It exits `0` when none is left, `2` when it could not start and `3`
when it stopped: run it again, and it goes on with the rest.

An imported Argon2id hash is never retired, whatever its cost. Nor does an import
bring a retired hash back: a rerun changes no account.

## The report

One JSON object per record, in the order of the file; `line` is the record's
line there.

```json
{"line":1,"status":"imported","source_subject":"24400320","sub":"0192f1c4-4444-7000-8000-000000000004"}
{"line":2,"status":"refused","reason":"unsupported_hash","source_subject":"24400321","email":"alan@example.com"}
```

| `status`           | Meaning                                                                       |
| ------------------ | ----------------------------------------------------------------------------- |
| `imported`         | The account was created under `sub`.                                          |
| `already_imported` | An earlier run created the account, under `sub`.                              |
| `would_import`     | In a dry run: a run would create it.                                          |
| `skipped`          | Nothing was written, since an account or an earlier import stands in the way. |
| `refused`          | Nothing was written, because of the record itself or an earlier one like it.  |

| `reason`                   | Meaning                                                                                                                                                                                                          |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `unsupported_hash`         | The hash is neither Argon2id nor PBKDF2 in the formats above.                                                                                                                                                    |
| `hash_out_of_limits`       | It is one of them, with a cost or a size outside the limits above. A PBKDF2 hash of fewer than 10000 iterations is one: that person resets the password at the source, or registers here.                        |
| `invalid_json`             | The line is not JSON.                                                                                                                                                                                            |
| `invalid_record`           | A member is missing or wrong; `members` names them.                                                                                                                                                              |
| `unknown_member`           | The record has a member this release does not know.                                                                                                                                                              |
| `duplicate_address`        | An earlier line has the address.                                                                                                                                                                                 |
| `duplicate_source_subject` | An earlier line has the source subject.                                                                                                                                                                          |
| `duplicate_id`             | An earlier line has the id.                                                                                                                                                                                      |
| `id_in_use`                | The id is not free: see [Keep the `sub`](#keep-the-sub).                                                                                                                                                         |
| `address_exists`           | An account of the realm holds the address, and no import made it from this source subject. The report does not name that account: anyone may have registered the address, so it need not be the source's person. |
| `identity_proof_differs`   | An earlier run imported the account from this record, which said the opposite in `identity_proved` then. Nothing was changed; the line has the account's `sub`.                                                  |
| `id_differs`               | An earlier run imported the account from this record, under another `sub` than the record's `id`. Nothing was changed; the line has the account's `sub`.                                                         |
| `source_subject_exists`    | The source subject was imported before, and its account does not hold this address: it changed its address, it was deleted, or the subject is another source's.                                                  |

### Re-key your apps

The issuer is new, and so is the `sub` of everyone whose record had no `id`. An
app that keyed its data by the old issuer and `sub` replaces them from the
report, `source_subject` to `sub`, for every line that has a `sub`. Where both
are the same, only the issuer changes. Never match people by address: OpenID
Connect Core 1.0 §5.7 (`openid-connect-core-1_0@live`) allows only `sub` and
`iss` together as a stable identifier.

To import from two providers whose identifiers can be the same, such as two
databases that both count from 1, put a prefix of your own on the
`source_subject` of each file, and take it off again when you re-key.

### Keep the files safe

The input holds password hashes and the report ties people to accounts. Make
the input readable by its owner only (`chmod 600`), as the report is, keep both
off shared disks, and delete the input once the import is done. The tool prints
counts, and never an address or a hash.

## What stays different

- **Passwords are checked as typed.** QAuth normalises a password it sets
  itself (Unicode NFC) and marks the hash. Nobody knows how the source treated
  one, so an imported hash has no mark. Someone whose password has accented
  letters may have to type it on the kind of keyboard they set it with, until
  a sign-in [replaces the hash](#the-first-sign-in-replaces-a-weaker-hash) or
  they set a new password.
- **The hash keeps its own cost until then.** Checking a hash that was not
  replaced yet takes another time than checking one QAuth made. An attacker who
  measures that can tell that an address has an imported account. For PBKDF2,
  [retiring the hashes](#retire-the-hashes-that-are-left) ends it. An imported
  Argon2id hash is never retired: a lighter one than the server's keeps its cost
  until the person signs in, and a costlier one until they set a new password.
- **Nothing else comes along.** Roles, groups, second factors, linked
  providers and sessions are not imported. An imported account joins the realm's
  default groups, as every new account does, and holds their roles.
- **A second factor is gone until it is set up again.** An account that needed
  one at the source signs in with its password alone here, and whoever has that
  password can set up a factor of their own first. For these accounts, require
  `setup_mfa` at the next sign-in
  ([Accounts](/operate/accounts/#manage-accounts-through-the-admin-api)) and ask
  the people to sign in soon.
- **The realm's password rules did not see the password.** Its length cannot be
  read from its hash, so the rule applies when the person sets a new one. A realm
  with a breach list (`password.breachListSource`) checks the password at the
  person's sign-in, as every presented one.
- **The account page shows no date** for the password's last change, as nobody
  knows it.
