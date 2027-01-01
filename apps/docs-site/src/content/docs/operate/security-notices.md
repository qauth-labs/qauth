---
title: Security notices
description: Which emails QAuth sends a person when something happens to their account, which three a realm may switch off and how, where a notice goes, what an account with no address gets, how a notice links to the security log, how a mail takes the realm's brand, and the metric that counts them.
sidebar:
  order: 14
lastVerified: '2027-01-01'
---

QAuth emails a person when something happens to their account that they would
want to know of, above all when somebody else did it. Each notice is a fixed
English text: a realm brands it, and cannot edit it.

## The notices

The **notice** is its name in the account API and in the metric.

| Notice                       | Sent when                                                                                                                           | A realm may switch it off     |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ----------------------------- |
| `new_device`                 | a browser the account had not been used in before signs in to it; the browser a person signed up in is not new                      | `notices.newDevice`           |
| `new_agent_grant`            | a person approves an AI agent on the consent screen, while the [Authority Tree](#a-new-agent-grant) is on                           | `notices.newAgentGrant`       |
| `password_changed`           | the password was changed or reset, also when a sign-in asked for a new one                                                          | no                            |
| `credential_disabled`        | the password or the authenticator app was disabled after 100 wrong attempts; at most once a day                                     | no                            |
| `credential_added`           | a passkey or an authenticator app was added                                                                                         | no                            |
| `credential_removed`         | a passkey, an authenticator app or the recovery codes were removed                                                                  | no                            |
| `recovery_code_used`         | a recovery code was used                                                                                                            | no                            |
| `recovery_codes_regenerated` | a new set of recovery codes replaced the old one                                                                                    | no                            |
| `recovery_codes_failed`      | 100 wrong recovery codes in a row were tried; at most once a day                                                                    | `notices.recoveryCodesFailed` |
| `send_ceiling_reached`       | more codes were asked for the address than the [send caps](/operate/observability/#per-address-send-caps) allow; at most once a day | no                            |
| `second_factor_failed`       | a wrong second factor followed the right password; at most once a day                                                               | no                            |
| `identifier_changed`         | the sign-in address or the contact address changed; sent to the old address                                                         | no                            |
| `setup_link_issued`          | an admin sent or copied a link that sets up or resets how the account signs in                                                      | no                            |
| `account_linked`             | a wallet, an upstream account or an enterprise identity was linked                                                                  | no                            |
| `account_unlinked`           | one of them was unlinked                                                                                                            | no                            |
| `account_deleted`            | the account was deleted, by its person or by an admin                                                                               | no                            |

The password's `credential_disabled` notice and the `send_ceiling_reached`
notice carry a single-use link to the password reset, valid 24 hours. No other
notice carries a code, a link that signs anybody in, or any other secret.

A notice of something an admin did says so, and so does the one of a passkey
set through an admin's one-time link.

Some links of accounts end in bulk: when an upstream provider is deleted, when
a change of what it trusts unlinks its accounts, and when a realm file import
removes it. Those people get no mail; each account's security log has the
entry.

## A new agent grant

With `AUTHORITY_TREE_ENABLED` on, each approval of an AI agent on the consent
screen starts an
[Authority Tree](/operate/clients/#agent-clients-and-the-authority-tree), and
the account's owner is told of it. Someone who did not approve the agent learns
of it that way and can remove its access. The mail says:

- which agent it is: the host QAuth verified, or that none was, then the name the
  agent gives itself, which no mail client turns into a link;
- when it was approved, in UTC;
- the browser it was approved in and its approximate location, when they are
  known. The location comes from the database of `DEVICE_LOCATION_DB_PATH`.

An approval without "Remember this decision" is for one time. It gives the agent
no refresh token, and the console lists no access to remove. The mail then says
that this access ends by itself.

It names no scope, no IP address and no `tree_id`. It goes out as soon as the
person approves, whether or not the agent then redeems its code. A refresh and a
token exchange send nothing, and neither does the approval of a device.

The entry in the security log is the approval's own: `consent_granted`, marked
`newAgentGrant`. With the switch off, its default, no such mail goes out and no
entry has the mark.

## Switch a notice off

The realm policies `notices.newDevice`, `notices.newAgentGrant` and
`notices.recoveryCodesFailed` are on by default. An admin switches one off on the
admin console's Login settings page, or through the admin API:

```json
{ "notices": { "newDevice": false } }
```

From then on the event sends no mail. The event itself is still recorded, so the
person's security log shows it, and the operator's alert for wrong recovery
codes still goes out. The other notices have no setting: a change that names
one, such as `{ "notices": { "passwordChanged": false } }`, is refused as an
unknown field, in the admin API and in a realm file.

A person reads which notices their account gets with the account API's
[`GET /account/v1-rc.1/notification-preferences`](/integrate/api-reference/#get-accountv1-rc1notification-preferences).

## Where a notice goes

A notice goes to the account's contact address: the address of its password,
else the one an admin's set-up link was mailed to, else the contact address the
person proved. An account with none gets no mail; its security log has the
entry. The notice of a changed address goes to the old address, and the two
that carry a reset link go to the address the link is bound to.

## The link to the security log

A notice can lead the person to their security log in the account console. The console runs on a host of its
own, so the server has to be told where: set the realm policy
`accounts.consoleUrl` to its origin, with no path and no final slash. A change
of it is a security operation, which an admin's passkey approves.

```json
{ "accounts": { "consoleUrl": "https://account.example.com" } }
```

The mail links to `<issuer>/auth/security-log` on the realm's own host, which
redirects to `/security-log` of that console, where the person signs in. The
link holds no secret. While the policy is unset, notices carry no such link. A
notice to a person who cannot open the account, such as the one of a deletion,
never does.

The notice of a new agent grant has a second link, `<issuer>/auth/agents`. It
redirects to the console's page that lists the agents with access to the account
and removes it, today `/connected-apps`.

## The mail's look

Every mail of a realm, codes included, takes the realm's brand: its light
logo, its light colours, and the `name` and `footer` of its English strings
(`brand.*`, on the admin console's Brand page). Without them it carries the
sender's name (`mail.fromName`) and QAuth's own colours. A primary colour that
would make the button or the links unreadable is not used. The logo travels in
the mail, so a mail client fetches nothing from the server.

A mail takes no link from the brand settings, and every link it holds is built
from the realm's issuer, never from a request.

## Watch them

`qauth_security_notices_total` counts each notice by what became of it
([Metrics](/operate/observability/#metrics-get-internalmetrics)). A mail the transport refused
is also logged as an error, with neither the address nor the link.

An `admin` node whose roles are split from `api` cannot open a realm's own SMTP
password or Resend key, since the `admin` role decrypts no stored secret. In a
realm that has one, the notices of what an admin did there are not sent: each is
logged and counted as `failed`. A realm that uses the deployment's mail
transport is not affected.
