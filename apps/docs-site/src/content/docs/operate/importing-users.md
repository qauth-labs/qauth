---
title: Migrating users
description: How to move password accounts in from another identity provider with db:import-users — which password hashes are taken over, the file it reads, when an address counts as verified, the report that maps each source subject to its new sub, running it again, and what to do about everyone else.
sidebar:
  order: 13
lastVerified: '2026-12-23'
---

`db:import-users` brings password accounts from another identity provider into
a realm. People go on signing in with the password they already have: the tool
takes over its **Argon2id** hash. It is an operator's command, run on a host
that holds the database credentials, and it writes to the database directly
([ADR-017](/reference/records/adr/017-first-party-login/), Decision 12).

## Who can be imported

| At the source, the person has                              | What to do                                                                                     |
| ---------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| an email address and a password hashed with **Argon2id**   | Import the account.                                                                            |
| a password hashed any other way (bcrypt, PBKDF2, scrypt …) | They sign in through the old provider, configured as an upstream OpenID Connect provider.      |
| no password (a social or enterprise sign-in)               | They sign in through that provider, configured as an upstream provider.                        |
| no email address                                           | They cannot be imported: the address is the [sign-in identifier](/operate/accounts/) in QAuth. |

A hash in another format is never imported. The report lists the record, so
you know who is left.

## The file

One JSON object per line (JSON Lines), in UTF-8:

```json
{"email":"ada@example.com","identity_proved":true,"password_hash":"$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQxMjM0NTY$…","source_subject":"24400320"}
{"email":"grace@example.com","identity_proved":false,"password_hash":"$argon2id$v=19$m=7168,t=5,p=1$b3RoZXJzYWx0MTIzNDU$…"}
```

| Member            | Required | Meaning                                                                                                                                                                                       |
| ----------------- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `email`           | yes      | The person's address. It becomes the account's sign-in identifier, in lower case.                                                                                                             |
| `identity_proved` | yes      | `true` only when the source proved the account's primary identity, for a password account that it confirmed the address. See [Verified or not](#verified-or-not).                             |
| `password_hash`   | yes      | The Argon2id hash in the PHC string format, exactly as above: version 19, the parameters `m`, `t` and `p` in this order, and unpadded base64.                                                 |
| `source_subject`  | no       | The account's identifier at the source, its `sub` there, at most 255 characters. Give it: it is how the report maps the old identifier to the new one, and how a rerun recognises an account. |

A member the release does not know fails its record, so nothing in the file is
dropped in silence. An address or a source subject may appear once: the first
record that can be imported is taken, and later ones are refused.

Every sign-in runs the hash with its own parameters, so the import limits what
one may cost: at most 262144 KiB of memory (`m`), 10 passes (`t`) and 255 lanes
(`p`), with a salt of 8 to 64 bytes and a tag of 16 to 64. A server that holds
hashes above its own `PASSWORD_MEMORY_COST` needs the memory for them
([Docker](/operate/docker/)).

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
applies.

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

It exits `0` when every record is imported, `1` when some were refused or
skipped, `2` on a usage error (nothing is written) and `3` when it stopped.
Under `pnpm nx` every failure is `1`: run
`pnpm --dir apps/auth-server exec tsx src/import-users.ts` for the codes.

### Run it again

A record whose account exists is skipped, so the command can be run again with
the same file, after it stopped or after you corrected some records. Name a new
`--report` file each time: a report is never overwritten. An account an earlier
run imported from the same source subject is reported as `already_imported`,
with its `sub`.

A rerun recognises imported accounts by their `user.imported` events, which the
realm keeps as long as its other admin events (`retention.adminEventDays`, 365
days by default). After that, a rerun still creates no second account for an
address, but it no longer reports the account's `sub`. Keep the first report.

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
| `unsupported_hash`         | The hash is not Argon2id in the format above.                                                                                                                                                                    |
| `hash_out_of_limits`       | It is Argon2id, with a cost or a size past the limits above.                                                                                                                                                     |
| `invalid_json`             | The line is not JSON.                                                                                                                                                                                            |
| `invalid_record`           | A member is missing or wrong; `members` names them.                                                                                                                                                              |
| `unknown_member`           | The record has a member this release does not know.                                                                                                                                                              |
| `duplicate_address`        | An earlier line has the address.                                                                                                                                                                                 |
| `duplicate_source_subject` | An earlier line has the source subject.                                                                                                                                                                          |
| `address_exists`           | An account of the realm holds the address, and no import made it from this source subject. The report does not name that account: anyone may have registered the address, so it need not be the source's person. |
| `source_subject_exists`    | The source subject was imported before, and its account does not hold this address: it changed its address, it was deleted, or the subject is another source's.                                                  |

### Re-key your apps

The person's `sub` is new, and so is the issuer. An app that keyed its data by
the old issuer and `sub` replaces them from the report, `source_subject` to
`sub`, for the lines that are `imported` or `already_imported`. Never match
people by address: OpenID Connect Core 1.0 §5.7 (`openid-connect-core-1_0@live`)
allows only `sub` and `iss` together as a stable identifier.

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
  they set a new one.
- **The hash keeps its own cost.** A hash weaker than QAuth's defaults stays as
  it is until the person changes the password, and checking it takes another
  time than checking one QAuth made. An attacker who measures that can tell
  that an address has an imported account.
- **Nothing else comes along.** Names, roles, groups, second factors, linked
  providers and sessions are not imported. The person sets up a passkey or an
  authenticator app again.
- **The account page shows no date** for the password's last change, as nobody
  knows it.
