---
title: SDKs
description: QAuth's SDK packages, what each one is for, and which one to use.
sidebar:
  order: 0
lastVerified: '2027-01-02'
---

QAuth speaks standard OAuth 2.1 and OpenID Connect, so any conformant library works with it. Its
own SDKs add QAuth's rules on top: the checks a resource server must make, a session that keeps
tokens away from the browser, and a typed client of the admin API. They are TypeScript packages
under the `@qauth-labs` scope on npm, set by
[ADR-018](/reference/records/adr/018-1-0-scope-and-stability/) §6.

## Which one to use

| You are building                                                    | Use                                                            | Guide                                                               |
| ------------------------------------------------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------- |
| An API or an MCP server that accepts QAuth's access tokens          | `@qauth-labs/resource-guard`                                   | [resource-guard](/sdks/resource-guard/)                             |
| A server-side web app, or the backend for frontend of a browser app | `@qauth-labs/node`                                             | [node](/sdks/node/)                                                 |
| A script, CI job or tool that manages realms as a service account   | `@qauth-labs/admin`                                            | [admin](/sdks/admin/)                                               |
| A native app that signs users in with its own screens               | The `/first-party` subpath of `@qauth-labs/node`, experimental | [First-party sign-in](/sdks/first-party/)                           |
| Any of these in another language                                    | Your language's OAuth library, and QAuth's rules               | [Raw HTTP](/sdks/raw-http/)                                         |
| An AuthMethod plugin that adds a way to sign in                     | `@qauth-labs/plugin-sdk`                                       | [AuthMethod contract](/extend/auth-method-contract/)                |
| A credential adapter for an agent's credential on another platform  | The `/credential-adapter` subpath of `@qauth-labs/plugin-sdk`  | [Credential adapter contract](/extend/credential-adapter-contract/) |

**There is no browser token SDK.** A browser app signs in through its own server, a backend for
frontend (BFF), with `@qauth-labs/node`: the server keeps the tokens and the browser holds only a
session cookie. A token in browser storage is readable by any script that runs on the page.

## Versions and stability

Every package carries QAuth's version: `@qauth-labs/node@0.4.0` is the SDK of QAuth 0.4.0. At this
page's last check, npm's `latest` tag was 0.3.1 and its `next` tag 0.3.0-rc.0.

| Package                                | Status today                                             | In 1.0                    |
| -------------------------------------- | -------------------------------------------------------- | ------------------------- |
| `@qauth-labs/resource-guard`           | Published; DPoP and the delegation chain from 0.3.1      | Stable                    |
| `@qauth-labs/node`                     | Published                                                | Stable                    |
| `@qauth-labs/node/first-party`         | Experimental, from 0.4.0; its endpoint is off by default | Experimental              |
| `@qauth-labs/admin`                    | From 0.3.1; the admin API it calls is experimental       | Stable                    |
| `@qauth-labs/agent` and `qauth-broker` | Planned, in #720                                         | Stable                    |
| `@qauth-labs/plugin-sdk`               | Published; the plugin API is experimental                | Experimental with the API |

Stable means the promise of ADR-018 §5: a deprecation is announced in a minor release, and the
removal comes at least 12 months later, in a new major release only. Until QAuth 1.0.0, no package
is under that promise yet: a minor release may change one, and the [changelog](https://github.com/qauth-labs/qauth/blob/main/CHANGELOG.md)
says so. The [status page](/reference/status/) says what ships today.

A Python `resource-guard` comes in 1.x, and Go later (ADR-018 §6). Every SDK runs the same
language-neutral test vectors.

## Runnable examples

The repository's [`examples/`](https://github.com/qauth-labs/qauth/tree/main/examples) directory
holds three apps that use the SDKs, and CI runs each against a QAuth started from the repository's
Compose file:

- `guarded-api`: a Fastify API guarded by `resource-guard`;
- `bff`: a backend for frontend on Fastify with `@qauth-labs/node`: sign-in, session, refresh,
  logout and token exchange;
- `admin-ci`: a CI job that uses `@qauth-labs/admin` to export a realm and check it against a
  committed realm file.
