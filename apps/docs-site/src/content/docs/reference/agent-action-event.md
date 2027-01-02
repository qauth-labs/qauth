---
title: Agent action event
description: The event by which a resource or an agent's own side reports to QAuth what an agent did — its members and their limits, which of them are only a claim, and how the digest of the arguments is made.
sidebar:
  order: 6
lastVerified: '2027-01-02'
---

A resource server that an agent calls, or the program that holds the agent's keys, can tell QAuth
what the agent did. It says so in a Security Event Token (SET, RFC 8417) with the one event type on
this page ([ADR-014 §7](/reference/records/adr/014-agent-authority-tree/)).

**No endpoint of QAuth takes this event yet**: [#1708](https://github.com/qauth-labs/qauth/issues/1708)
is to add it. The type is fixed first, so that whoever sends the event and whoever takes it are built
against the same rules. Its [test vectors](https://github.com/qauth-labs/qauth/blob/main/test-vectors/agent/action-event.json)
have a case for each of them.

The [SSF events](/reference/ssf-events/) go the other way: QAuth sends those.

A resource server is to report only about the tokens that were meant for it. The operator says which
resources those are, in [`event_audiences`](/operate/clients/#who-may-report-what-an-agent-did) of its
client.

## The type

```text
https://schemas.qauth.dev/secevent/agent-action/v1-rc.0
```

The address is a name. Nothing fetches it, and it need not resolve. Until QAuth 1.0.0 the version is
a release candidate and nothing about it is promised: a breaking change raises the last number
([ADR-018 §5](/reference/records/adr/018-1-0-scope-and-stability/)).

## The claims of the token

```json
{
  "sub_id": {
    "format": "jwt_id",
    "iss": "https://auth.example.com",
    "jti": "0198c7a2-5b1e-7c3d-9f4a-2b6d8e0f1a3c"
  },
  "toe": 1798876800,
  "txn": "8f14e45f-ceea-467f-a8d5-91c0a7b3d2e1",
  "events": {
    "https://schemas.qauth.dev/secevent/agent-action/v1-rc.0": {
      "action": "tool.call",
      "resource": "https://mcp.example.com/",
      "decision": "allow",
      "outcome": "ok",
      "tool": "label_pull_request",
      "arguments_digest": "sha-256:XlX2AxiJtJE-FsvoAFc4wvXxNQ7iZwKbjdTT3FW1des"
    }
  }
}
```

- `sub_id` names the access token the agent acted with, in the format `jwt_id` (SSF 1.0 §3.5.1):
  `iss`, 1 to 2048 characters, and `jti`, 1 to 255, as the token has them, without control
  characters, and no other member.
- `toe`, when it happened, and `txn`, which is the same in every report of one call, are claims of
  the token (RFC 8417 §2.2). In the event they are refused.
- `events` has this event and no other.

The token's `iss`, `aud`, `iat` and `jti` are left out above.

## The members

| Member             | Required | Rule                                                                                                  | What it says                                                    |
| ------------------ | -------- | ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| `action`           | yes      | `^[a-z][a-z0-9._:-]*$`, at most 64 characters                                                         | What was done, such as `git-push`.                              |
| `resource`         | yes      | 1 to 2048 characters, no control characters                                                           | What it was done to.                                            |
| `decision`         | yes      | `allow` or `deny`                                                                                     | Whether the sender let it happen.                               |
| `outcome`          | no       | `ok` or `error`, only when `decision` is `allow`                                                      | How it ended.                                                   |
| `tool`             | no       | 1 to 128 characters of printable text                                                                 | The tool that was called.                                       |
| `arguments_digest` | no       | `sha-256:` and 43 characters of base64url, without unused bits set                                    | [The digest](#the-digest-of-the-arguments) of its arguments.    |
| `commits`          | no       | 1 to 256 hashes of 40 or 64 lower-case hexadecimal characters, only when `action` is `git-push`       | The commits of the push, also of one that was denied or failed. |
| `model`            | no       | `^[A-Za-z0-9._:/-]+$`, at most 128 bytes                                                              | The model that asked for the action.                            |
| `reason`           | no       | at most 200 bytes of printable text in Unicode NFC, as the `purpose` of an [agent's request][purpose] | Why, in the sender's words.                                     |

[purpose]: /integrate/agent-authorization/#say-what-the-agent-is-going-to-do

A member that is absent is left out, never `null`. An event with any other member is refused, and so
is one that breaks a rule: QAuth repairs nothing and drops nothing. The sender's error code is
`invalid_request` (RFC 8935 §2.4).

- A **character** is a Unicode code point, not a UTF-16 code unit.
- A **control character** is one of the category `Cc`, or a bidirectional control such as U+202E,
  which turns around the text beside it.
- **Printable text** has something to see in it. It holds no control, format, private-use or
  unassigned character, no line separator, none that fonts draw as nothing, and no more than four
  combining marks in a row.

There is no member for the agent. QAuth takes the agent, its type and its tree from its own record of
the token that `sub_id` names, and refuses an event with an `agent`.

## Before you send one

One member that breaks a rule costs the whole report, and the agent chooses some of the values: the
tool it calls, its reason, how much it pushes. An agent must not be able to hide an action that way.

- Check each value against the rules before you sign. Leave out an optional member that breaks one.
- Never shorten `commits`. A list of 256 looks like the whole push.
- Percent-encode what `resource` may not hold. Take out a user name and password, as in
  `https://name:token@git.example.com/`, and every secret of the query.
- Put no secret in `reason`. People read it.
- Give each event a `jti` of its own, across all instances that send under your `client_id`, such as
  a random UUID. Send the same event again with the same `jti`. An event under a `jti` that came
  before is taken for a repeat and dropped, and you are not told.

## What is only a claim

The signature proves who sent the report. It proves nothing about what the report says, and QAuth
checks no member against anything. What a member is worth depends on who sent it:

| Member                                                                  | From a resource                      | From an agent's own side |
| ----------------------------------------------------------------------- | ------------------------------------ | ------------------------ |
| `action`, `resource`, `decision`, `outcome`, `tool`, `arguments_digest` | What the resource itself did and saw | Only a claim             |
| `toe`, `txn` of the token                                               | What the resource itself says        | Only a claim             |
| `commits`                                                               | What the resource itself received    | Only a claim             |
| `model`, `reason`                                                       | Only a claim, which it was told      | Only a claim             |

An agent's own side reports on itself: it may also leave a report out, and nobody can tell. A model's
name is what a program says of itself, whoever passes it on. `model` and `reason` are for people to
read: no decision may rest on them, and whatever shows them says that they are unverified.

A sender may write any `resource`, also one that is not its own. Whatever shows a member escapes it.
`resource` may hold characters that print nothing, so show those too: two that look the same may
differ.

## The digest of the arguments

The arguments of a call never leave the resource. `arguments_digest` is for comparing two logs: the
agent's side and the resource compute the same digest when they saw the same arguments.

1. Take the arguments of the call as one JSON value, such as the `arguments` object of an MCP
   `tools/call`.
2. Write it in the form of the JSON Canonicalization Scheme
   ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)), in UTF-8: members sorted, no white space,
   each number in its one form.
3. Hash these bytes with SHA-256.
4. Encode the 32 bytes of the hash in base64url without padding, 43 characters, and put `sha-256:`
   before them.

The arguments

```json
{ "repo": "acme/widgets", "pull": 42.0, "labels": ["release", "urgent"] }
```

have the canonical form

```text
{"labels":["release","urgent"],"pull":42,"repo":"acme/widgets"}
```

and the digest

```text
sha-256:XlX2AxiJtJE-FsvoAFc4wvXxNQ7iZwKbjdTT3FW1des
```

Leave the digest out when the arguments have no canonical form (RFC 8785 §3.1): a member name that
is there twice, an integer that a double does not hold, such as `9007199254740993`, or half a
surrogate pair in a string. Check the text as it came. A parser keeps one of the two members and
rounds the integer, and two calls that differ then have one digest.

A digest hides only what nobody can guess: whoever knows all but a short secret in the arguments
finds the rest by trying. Leave it out for a tool that takes a password or a code.
