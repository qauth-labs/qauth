# A minimal QAuth credential adapter

A credential adapter for the Example Host, a code host that does not exist,
written against `@qauth-labs/plugin-sdk` alone: the shape of an adapter in its own
repository. It exports its adapter as `credentialAdapter` and passes the contract
test kit. [The credential adapter
contract](https://docs.qauth.dev/extend/credential-adapter-contract/) is the guide.

| File                    | What it is                                                                   |
| ----------------------- | ---------------------------------------------------------------------------- |
| `src/index.ts`          | The adapter: its config schema and `credentialAdapter`. Read this first.     |
| `src/build-manifest.ts` | Writes `qauth-plugin.json`, the package's manifest, at the end of the build. |
| `src/mock-host/`        | [The Example Host](#the-mock-host). Test support.                            |
| `src/scenario.ts`       | What the kit runs the adapter on: the mock host in the same process.         |
| `src/index.test.ts`     | `checkCredentialAdapter`, under Node's own test runner.                      |
| `tsconfig.json`         | The build: Node's ESM and declarations, from `src/` to `dist/`.              |

QAuth's release workflow builds and runs this example against the packed SDK in an
empty project (`scripts/sdk-release/smoke.mjs`), so it stays an adapter that
installs, type-checks and passes the kit. The server's own integration tests load it
too; its images do not have it.

## In your own repository

Copy `src/` and `tsconfig.json`, put your platform in place of the Example Host, and
add a `package.json` like this one:

```json
{
  "name": "@example/qauth-adapter-example-host",
  "version": "0.1.0",
  "type": "module",
  "exports": {
    ".": { "types": "./dist/index.d.ts", "import": "./dist/index.js" }
  },
  "files": ["dist/index.js", "dist/index.d.ts", "qauth-plugin.json"],
  "scripts": {
    "build": "tsc -p tsconfig.json && node dist/build-manifest.js",
    "test": "npm run build && node --test dist/index.test.js"
  },
  "dependencies": {
    "@qauth-labs/plugin-sdk": "<version>"
  },
  "peerDependencies": {
    "zod": "^4.6.7"
  },
  "devDependencies": {
    "@types/node": "^22",
    "typescript": "^7.1.2",
    "zod": "^4.6.7"
  }
}
```

Put the version of the QAuth release your adapter is for in place of `<version>`. It
has to be one with the entry point `/credential-adapter`, which 0.4.0 does not have.
`files` names what is published, so the mock host and the scenario are not in the
package.

## The mock host

QAuth's own suites test with the adapter and this host, since a real adapter lives
in another repository. It has accounts, repositories, apps with an RSA key, their
installations and tokens for an hour. Where it matters it behaves as real hosts do:

- an id is a JSON number past the safe integer range;
- a repository or an account with a new name answers under the former one with a
  redirect, until somebody else takes that name;
- a request for a token that leaves a list out gets everything;
- a limit is a `403` that only its `retry-after` tells from a refusal.

### As a program

It needs Node 24 or later, `openssl` and `git`, and imports no package:

```bash
node src/mock-host/main.ts --address 127.0.0.1 --port 0
```

Once it listens it writes one line of JSON, and it runs until it gets `SIGTERM`:

```json
{
  "origin": "https://127.0.0.1:41893",
  "certificate": "-----BEGIN CERTIFICATE-----…"
}
```

The certificate is made at each start and is for that address alone. Trust it with
the `ca` of a Node client, `NODE_EXTRA_CA_CERTS` or `GIT_SSL_CAINFO`.

QAuth's egress client refuses a loopback or private address. For a server under
test, give the machine an address of a public block that serves nobody, as
`.github/workflows/ci.yml` does for client documents, and pass it as `--address`. Or
list the range `127.0.0.1/32` in the file of `EGRESS_ALLOWLIST_PATH`.

### Its control path

The host starts empty. `POST /control/<action>` takes a JSON object and changes it,
for whoever reaches the address: run it only where tests run.

| Action               | Members                                                                                        | What it does                                                          |
| -------------------- | ---------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| `add-account`        | `login`                                                                                        | Answers the `id`.                                                     |
| `rename-account`     | `id`, `login`                                                                                  |                                                                       |
| `add-repository`     | `account_id`, `name`                                                                           | Answers the `id`. Its `git` repository has one commit.                |
| `rename-repository`  | `id`, `name`                                                                                   |                                                                       |
| `add-app`            | `name`, `public_key` (PEM)                                                                     | Answers the `id`, the `iss` of its assertions.                        |
| `install`            | `app_id`, `account_id`                                                                         | Answers the `id`. It reaches every repository of the account.         |
| `set-token-lifetime` | `seconds`                                                                                      | For the tokens made after it.                                         |
| `set-fault`          | `kind`: `not-found`, `forbidden`, `rate-limited`, `silent`, `wider`, `without-lists` or `none` | What every call of the API gets, until the next one.                  |
| `notify`             | `installation_id`, `url`, `secret`                                                             | Sends the signed notice of an installation, and answers its `status`. |

- `wider` also takes `repository_ids` and `permissions` (`{ "tasks": "write" }`): each
  token made then has them beside what was asked for.
- `GET /control/requests` answers every request the host received, as it came, with
  its headers and its body.

`git` is at `/<account>/<repository>.git`, with the user name `app-token` and a token
as the password. A token clones with `sources: read` and pushes with `sources: write`.
