---
title: Published images
description: The container images each QAuth release publishes, how to run them by digest, how to verify their signature, provenance and SBOM before you do, and how to build your own image with an AuthMethod plugin added.
sidebar:
  order: 9
lastVerified: '2026-12-31'
---

Each QAuth release from 0.4.0 on publishes six container images, built once
from the release tag by the repository's `release-images` workflow
(`release-images.yml` in the workflows directory). Together they are every
QAuth program a deployment runs:

| Image                                       | What it is                                                                                              |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| `ghcr.io/qauth-labs/qauth/auth-server`      | The authorization server, from `apps/auth-server/Dockerfile`                                            |
| `ghcr.io/qauth-labs/qauth/migration-runner` | The program every upgrade runs first, from `apps/migration-runner/Dockerfile`                           |
| `ghcr.io/qauth-labs/qauth/ceremony-app`     | The sign-in and consent pages, under `/ui/*` of the realm's origin, from `apps/ceremony-app/Dockerfile` |
| `ghcr.io/qauth-labs/qauth/account-console`  | The console where a person manages their own account, from `apps/account-console/Dockerfile`            |
| `ghcr.io/qauth-labs/qauth/admin-console`    | The console where admins manage realms, from `apps/admin-console/Dockerfile`                            |
| `ghcr.io/qauth-labs/qauth/developer-portal` | The portal where developers register apps and resource servers, from `apps/developer-portal/Dockerfile` |

All are `linux/amd64` only for now. The `qauth` command line is not an image:
it is [a file attached to the release](/operate/realm-file/#install-it).

Releases before 0.4.0 publish `auth-server` and `migration-runner` alone.
Build the others from that release's own source, for example the ceremony app:

```bash
git checkout v0.3.1
docker build -f apps/ceremony-app/Dockerfile -t registry.example.com/qauth-ceremony-app:0.3.1 .
```

A deployment needs the first three where people sign in with a browser: the
auth server draws no sign-in page. In place of the ceremony app you can run a
UI of your own on the [Interaction API](/reference/interaction-api/)
([Hosted UI](/integrate/hosted-ui/#replacing-the-reference-app)). The two
consoles and the portal are clients of the public APIs, and each is optional.

## One image, any host

No image is built for a host. Each program reads every address, client id and
key file when it starts, from its environment, so the image you verified in
one environment is the one you run in the next:

| Image              | What names your hosts                                                      | All settings                                                                                        |
| ------------------ | -------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `ceremony-app`     | `INTERACTION_API_URL`                                                      | [Its README](https://github.com/qauth-labs/qauth/blob/main/apps/ceremony-app/README.md#settings)    |
| `account-console`  | `ACCOUNT_CONSOLE_ISSUER`, `ACCOUNT_CONSOLE_URL`                            | [Its README](https://github.com/qauth-labs/qauth/blob/main/apps/account-console/README.md#settings) |
| `admin-console`    | `ADMIN_CONSOLE_ISSUER`, `ADMIN_CONSOLE_ADMIN_API_URL`, `ADMIN_CONSOLE_URL` | [Its README](https://github.com/qauth-labs/qauth/blob/main/apps/admin-console/README.md#settings)   |
| `developer-portal` | `AUTH_SERVER_URL`, `PORTAL_ISSUER`, `PORTAL_URL`                           | [Developer portal](/portal/guide/#environment-variables)                                            |

One running copy signs people in at one realm: for a second realm, run the
same image again with that realm's values. Every release checks this on the
digests it published: it starts each of these images twice at once, for two
realm hosts.

## What the images are built on

| Image                                                                                         | Base                                          | Shell |
| --------------------------------------------------------------------------------------------- | --------------------------------------------- | ----- |
| `auth-server`                                                                                 | `node:26-trixie-slim`                         | Yes   |
| `migration-runner`, `ceremony-app`, `account-console`, `admin-console` and `developer-portal` | `gcr.io/distroless/nodejs26-debian13:nonroot` | No    |

Both are Debian 13 with glibc, and every image runs as uid 1001 and gid 1001,
named `nodejs`. The auth server keeps a shell because operators run its commands
in the container, and an image of your own on top of it can `RUN` what it needs.

The program below `/app` belongs to root in every image. The user that runs it
can read it and change nothing, so a fault in the process cannot change the code
it runs. The program needs no other privilege either: start it as
[the Compose files do](/operate/docker/#what-a-qauth-container-can-do), with a
read-only file system and no Linux capability.

The others hold Node, the program and the C library, with no shell and no
package manager. In one of them:

- `docker exec` runs `node`, not `sh`:
  `docker compose exec developer-portal node -p process.version`.
- A healthcheck of your own takes the exec form, `["CMD", "node", "-e", "…"]`.
  `CMD-SHELL` cannot run.
- A web app's `command:` names the script alone, `server/index.mjs`: `node` is
  the image's entrypoint. The migration runner's is its arguments, such as
  `--check`.
- An image built on top of one can `COPY` files in, and cannot `RUN` anything.
  Leave out `--chown`, so that the files belong to root like the rest.

Releases up to 0.3.1 are built on Alpine:
[what changes for a deployment](/operate/upgrades/#the-images-are-built-on-debian-not-alpine).

## The mode the images run in

Every image that runs a server sets `NODE_ENV=production`, so a container that
says nothing else runs in production mode. The `auth-server` image sets it since
0.4.2 ([#1843](https://github.com/qauth-labs/qauth/issues/1843)): give a
container of an earlier release the variable yourself. The migration runner
reads no `NODE_ENV`, and the ceremony app, the consoles and the portal have no
setting that depends on it.

On the auth server, these settings do:

| Setting                                                      | In production mode                                                                                                                                                                                                                                                        |
| ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `KEK` / `KEK_PATH`, and `KEK_PREVIOUS` / `KEK_PREVIOUS_PATH` | A process that holds the signer does not start without a KEK, and refuses the published development KEK in each of them ([Keys](/operate/keys/#the-kek)). In development mode, it uses the development KEK when none is set, and warns                                    |
| `SESSION_COOKIE_SECRET`                                      | The server does not start with a value that QAuth's examples published                                                                                                                                                                                                    |
| `ADMIN_API_BASE_URL`                                         | Where the admin API runs, it must be an `https` URL, unless it and `ADMIN_API_HOST` both name loopback                                                                                                                                                                    |
| `CORS_ORIGIN`                                                | Unset allows no browser origin. In development mode, unset allows every origin                                                                                                                                                                                            |
| `ENABLE_SWAGGER`                                             | Unset is off, and `/docs` answers `404`. In development mode, unset is on                                                                                                                                                                                                 |
| A realm's `mail.provider`                                    | A realm on `mock` counts as one that cannot send mail: the sign-in pages offer no password reset and refuse an account whose address is not verified, and an admin can mail no invitation and no sign-in link. Each boot warns about the realm, and the log shows no mail |
| `LOG_PRETTY`                                                 | No effect: the log is JSON. Leave it unset in the image: in development mode the server does not start with it, since the image holds no pretty printer                                                                                                                   |

For a trial that holds no real accounts, `NODE_ENV=development` runs the image
in development mode. Never use it for a server that others can reach: without a
KEK, its keys are wrapped with one that anyone can read, and its log shows the
address and the start of the text of each mail to a realm on `mock`.

## Tags and digests

A release `vX.Y.Z` is tagged `X.Y.Z` and `X.Y`. A release candidate
`vX.Y.Z-rc.N` is tagged only `X.Y.Z-rc.N`, so it never moves a stable tag.
There is no `latest` tag before 1.0.

The release sets the tags last, once every digest is signed, attested and
verified, and never moves an `X.Y.Z` that exists. `X.Y` moves with each patch
release; a digest cannot move. Pin the digest that the release's workflow run
lists in its summary, and keep the tag only as a readable comment:

```yaml
services:
  migration-runner:
    image: ghcr.io/qauth-labs/qauth/migration-runner@sha256:<digest> # 0.4.0
  auth-server:
    image: ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest> # 0.4.0
  ceremony-app:
    image: ghcr.io/qauth-labs/qauth/ceremony-app@sha256:<digest> # 0.4.0
```

In the repository's `docker-compose.yml`, each `image:` line replaces the
`build:` block of the service of the same name, the consoles' and the portal's
too. Use the digests of one release: the images of a release are tested with
one another. Everything else stays the same: the environment,
the keys and the order (the migration runner first, then the server). See
[Upgrades](/operate/upgrades/) for that order on every later version.

## Verify before you run

Every image digest is signed with cosign, keyless, by the release workflow's
own identity. Two attestations are attached to the same digest: build
provenance (SLSA) and an SPDX SBOM. Check all three before you deploy a digest,
with the version you mean to run, for example `0.4.0`, in place of `<version>`:
each command then refuses an image of any other release, workflow or branch.

The signature, with [cosign](https://docs.sigstore.dev/cosign/) 3.0 or later. The release
workflow signs with cosign 3, which stores the signature in the newer Sigstore bundle format;
cosign 2.x does not look there and reports `no signatures found` for a signed image:

```bash
cosign verify ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest> \
  --certificate-identity https://github.com/qauth-labs/qauth/.github/workflows/release-images.yml@refs/tags/v<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The provenance and the SBOM, with the `gh` command-line tool, 2.97.0 or later: older versions
have flaws in this check. These need no cosign, and they check the same signing identity (the
release workflow at that tag), so they also serve as the alternative when cosign 3 is not at hand:

```bash
gh attestation verify oci://ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest> \
  --repo qauth-labs/qauth \
  --signer-workflow qauth-labs/qauth/.github/workflows/release-images.yml \
  --source-ref refs/tags/v<version> \
  --deny-self-hosted-runners

gh attestation verify oci://ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest> \
  --repo qauth-labs/qauth \
  --signer-workflow qauth-labs/qauth/.github/workflows/release-images.yml \
  --source-ref refs/tags/v<version> \
  --deny-self-hosted-runners \
  --predicate-type https://spdx.dev/Document/v2.3
```

The first command proves which workflow run, commit and tag built the image.
The second proves that the SBOM attached to the image is the release's own;
add `--format json` to read it. Run the same commands for the digest of every image you deploy. The
release runs them too, on each digest it published.

The SBOM lists what a scan of the image finds: the base image's packages, and
the npm packages it holds a `package.json` of. The auth server is a bundle, and
the image keeps the `package.json` and the licence of each library in it under
`/app/bundled-packages`, so its SBOM lists them. The migration runner, the
ceremony app, the consoles and the portal are bundles too, and their SBOM does
not list the libraries inside. `pnpm-lock.yaml` at the release's tag names
those.

## Known vulnerabilities

A release does not scan its images for known vulnerabilities yet, so a tag says
nothing about them. To see today's findings, run a scanner of your own on the
digest, and again from time to time, because an advisory can be published after
the image.

A scanner reads the packages installed in the image, as the SBOM does, so it can
miss the libraries inside a bundled program. The repository's daily dependency
audit checks those, against `pnpm-lock.yaml` on `main`.

## The native ML-DSA-65 binding

The auth-server image builds QAuth's native ML-DSA-65 binding for its own
platform (`qauth-crypto-native.linux-x64-gnu.node` on `linux/amd64`) and ships
it beside a SHA-256 sidecar. At boot the server hashes the binding, compares
the digest with the sidecar, and only then loads it. One line of the boot log
says which backend signs and verifies ML-DSA-65:

```text
{..., "mlDsaBackend":"native", "binding":"qauth-crypto-native.linux-x64-gnu.node",
 "sha256":"<digest>", "integrity":"verified", "mlDsaEnabled":false,
 "msg":"ML-DSA-65 backend: native"}
```

`mlDsaEnabled` says whether `SIGNING_ALGORITHM_MODE` turns ML-DSA-65 on; the
binding is checked and loaded either way. A binding that does not match its
sidecar stops the boot, and so does one that is present but fails to load.
`QAUTH_NATIVE_ADDON_INTEGRITY` is `enforce` unless it is set. `permissive`
loads a binding that has no sidecar, unverified and with a warning, and never
one that does not match; keep the default.

The binding signs wherever it loads. A process that signs ML-DSA-65, one that
holds the `signer` role while `SIGNING_ALGORITHM_MODE` enables ML-DSA-65,
refuses to start without it, unless `ML_DSA_BACKEND=typescript` allows the
weaker TypeScript backend ([Configuration](/operate/configuration/)). The
metrics name the backend of each process (`qauth_ml_dsa_backend_info`) and
count the signatures each backend made (`qauth_ml_dsa_signatures_total`).

The image's signature and provenance cover the binding with the rest of the
image. On a release tag, the repository's `crypto-native` workflow also builds
the binding on its own, through the same Dockerfile stage, recipe and commit
time, and attests it. To check the image's binding against that attestation,
read the digest from the image, then download and verify the attested build:

```bash
docker run --rm --entrypoint sh ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest> \
  -c 'find /app -name "qauth-crypto-native.*.node.sha256" -exec cat {} +'

gh run download <run id> --repo qauth-labs/qauth --name crypto-native-linux-x64-gnu
gh attestation verify qauth-crypto-native.linux-x64-gnu.node \
  --repo qauth-labs/qauth \
  --signer-workflow qauth-labs/qauth/.github/workflows/crypto-native.yml \
  --source-ref refs/tags/v<version> \
  --deny-self-hosted-runners
sha256sum qauth-crypto-native.linux-x64-gnu.node
```

On releases up to 0.3.1, built on Alpine, the binding and the artifact are named
`linux-x64-musl`. The run id is the `crypto-native` run of the release tag. The two digests are
equal when both builds used the same base image and toolchain, which a
release's two workflows do when they run from the same tag at the same time.

## Add a plugin to the image

An [AuthMethod plugin](/extend/auth-method-contract/) is an npm package that the server finds by
name at boot, in its own `node_modules`. A process of the `web` role imports it; one that serves only
the admin API reads its manifest, `qauth-plugin.json`, and runs none of its code. Both need the
package, so run the same image for every role. The server never fetches code, so a deployment that uses
a plugin runs its own image: the published one, with the package added on top.

The published `auth-server` image runs one bundled program, `/app/main.js`, and imports a listed
plugin from `/app/node_modules/<package name>`. Install the plugin in a build
stage with npm and copy its directory there:

- **nested** (`--install-strategy=nested`), so the plugin's own dependencies, such as the plugin
  SDK, sit inside its directory and travel with it;
- **without its peer dependencies** (`--omit=peer`), so it takes `zod` from the server: a plugin's
  config schema must be built with the server's Zod, or the boot cannot read its secret members;
- **without install scripts** (`--ignore-scripts`);
- **from a lockfile you have read** (`npm ci`), at an exact version. Without a lockfile, npm
  resolves the ranges of the plugin's own dependencies again at every build, so a rebuild can put
  code nobody has read into the server.

Keep the plugin's `package.json` and `package-lock.json` in your build context, here in
`plugins/`. Write them once without installing anything, and read the lockfile before you commit
it:

```bash
mkdir plugins && cd plugins
npm init --yes > /dev/null
npm install --package-lock-only --save-exact --omit=dev --omit=peer \
  --install-strategy=nested --ignore-scripts @example/qauth-plugin-corp-sso@1.2.3
```

```dockerfile
# The QAuth release, by the digest you verified above.
ARG QAUTH_IMAGE=ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest>

# The build stage writes the files the server will run: pin it by digest too.
FROM node:26-trixie-slim@sha256:<digest> AS plugin
WORKDIR /plugin
COPY plugins/package.json plugins/package-lock.json ./
RUN npm ci --omit=dev --omit=peer --install-strategy=nested --ignore-scripts

FROM ${QAUTH_IMAGE}
COPY --from=plugin \
  /plugin/node_modules/@example/qauth-plugin-corp-sso \
  /app/node_modules/@example/qauth-plugin-corp-sso
```

The plugin's files belong to root, as the server's own do: the server reads them
and cannot change them.

The build stage is Debian 13 with glibc, as the server's image is. Keep it so: a dependency with a
native addon installed on Alpine does not load in the server.

Copy one directory per plugin, at the same path below `/app/node_modules` as its package name.
Then list the package and, unless it is on QAuth's first-party list, turn on the plugin API:

```bash
AUTH_METHOD_PLUGINS=@example/qauth-plugin-corp-sso
PLUGIN_API_ENABLED=true
```

At boot the server logs `AuthMethod plugin @example/qauth-plugin-corp-sso loaded` with the
plugin's `id` and `type`; an `admin` process without `web` logs that it read the manifest instead. A
package that is missing, has no manifest or, on `web`, cannot be imported stops the boot, and with
`PLUGIN_API_ENABLED` off it logs a warning that names the package and says why it was skipped. A
realm admin then enables and configures the plugin through the admin API
([Installing and enabling a plugin](/extend/auth-method-contract/#installing-and-enabling-a-plugin)).

A plugin release is built for one QAuth contract version, so rebuild this image at every QAuth
upgrade with the plugin version made for the new release; a mismatch stops the boot and says so
([Provider plugins ship a manifest](/operate/upgrades/#provider-plugins-ship-a-manifest)).
Move the lockfile to that version with the same `npm install --package-lock-only` in `plugins/`,
and read its diff before you commit it.
Your image is no longer the digest QAuth signed: verify the base digest before you build on it,
and pin the build stage by digest as well. `npm audit signatures` in the build stage checks that
the registry's signatures and attestations are valid, not who built the package: to know that,
read the version's provenance (on npmjs.com, or the attestation at
`npm view <package>@<version> dist.attestations.url`) and check that it names the plugin's own
repository and release workflow. Plugin code runs
in the process that serves sign-in, beside the server's keys in a single deployment, so add only a
package you trust as you trust the server. A `web` process without the `signer` role keeps it away
from the keys ([Service roles](/operate/service-roles/)).

For example, QAuth's own GitHub plugin, `@qauth-labs/plugin-github`, installs this way: the
end-to-end suite of its repository installs it with these flags into the released server image,
and its README names the plugin version made for each QAuth release.
The example's sources are in [qauth-labs/plugin-github](https://github.com/qauth-labs/plugin-github).

### Credential adapters

A [credential adapter](/extend/credential-adapter-contract/) lets the agents of an
[Authority Tree](/integrate/agent-authorization/#get-a-credential-of-another-platform) get
short-lived credentials of one outside platform. Its package goes into the image in the same way.
List it in a setting of its own, and turn both switches on:

```bash
AGENT_CREDENTIAL_ADAPTERS=@example/qauth-adapter-code-host
PLUGIN_API_ENABLED=true
AUTHORITY_TREE_ENABLED=true
```

- **Only a process of the `api` role loads it**, and only while both switches are on. With one of
  them off, the boot logs a warning that names the package and the switch, and nothing of the package
  is read.
- At boot the server logs `Credential adapter @example/qauth-adapter-code-host loaded` with the
  adapter's name. That name is in the path `/credentials/v1-rc.0/{adapter}` and in the
  [rights of an agent type](/operate/clients/#what-an-agent-type-may-ever-hold).
- A package that is missing, has no `qauth-plugin.json` or one of another contract
  version, or has the name of another adapter stops the boot.
- **The log line says `deletable`.** With `false`, nothing ends a credential of that platform before
  it expires, whatever you revoke at QAuth: its lifetime is the revocation window.
- **An adapter is code you trust as you trust the server.** In a single deployment it runs beside the
  server's keys, and the boot warns of that. An `api` process without the `signer` role keeps it away
  from them ([Service roles](/operate/service-roles/)).
- To let an agent type use it, list `urn:qauth:aud:credentials:v1-rc.0` in the `audience` of its
  client, and register the rights.

QAuth cannot be given an identity on a platform yet
([#1731](https://github.com/qauth-labs/qauth/issues/1731)), so a loaded adapter hands out no
credential so far.

### QAuth's provider plugins

QAuth makes these plugins. Each lives in its own repository and has its own version line, and each
README says which QAuth release a version is for, what to set up at the provider, and the config
members. None is on the first-party list, so each needs `PLUGIN_API_ENABLED=true`. Register the
redirect URI at the provider, once for each host a realm signs in on.

On QAuth `0.4`, install version `0.2.0` of each: it is written against the contract
`qauth-auth-method/1-rc.1`. QAuth `0.4` does not start with their version `0.1.0`, and an older
QAuth does not take `0.2.0`, so change the plugin and the server together. A realm keeps its
configuration under the same plugin `id`; each README's "Move from 0.1.0" has the steps and the
exceptions.

| Provider  | Package                                                                                 | Redirect URI to register                           |
| --------- | --------------------------------------------------------------------------------------- | -------------------------------------------------- |
| GitHub    | [`@qauth-labs/plugin-github`](https://github.com/qauth-labs/plugin-github#readme)       | `https://<realm host>/upstream/github/callback`    |
| Google    | [`@qauth-labs/plugin-google`](https://github.com/qauth-labs/plugin-google#readme)       | `https://<realm host>/upstream/google/callback`    |
| Microsoft | [`@qauth-labs/plugin-microsoft`](https://github.com/qauth-labs/plugin-microsoft#readme) | `https://<realm host>/upstream/microsoft/callback` |
| Apple     | [`@qauth-labs/plugin-apple`](https://github.com/qauth-labs/plugin-apple#readme)         | `https://<realm host>/upstream/apple/callback`     |

Google, Microsoft and Apple are [preset plugins](/extend/preset-plugins/), built on the server's
own OpenID Connect client. Apple's client secret is signed with the key Apple issues, which the
operator imports
([Sign in with Apple, step by step](/operate/keys/#sign-in-with-apple-step-by-step)).

## What a release runs

1. A maintainer pushes the tag. The tagged commit has to be on `main`, and a
   stable tag needs its `## [X.Y.Z]` section in `CHANGELOG.md` first, or the
   workflow stops.
2. The publish jobs wait in the `release` environment until a maintainer
   approves them.
3. Each image is built once and pushed by digest. Another job, which builds
   nothing, signs and attests that digest and writes it to the run's summary.
   No job that builds can sign.
4. The run verifies each digest with the commands above, and starts each
   browser app's image for two realm hosts at once.
5. The run starts the [reference distributed deployment](https://github.com/qauth-labs/qauth/tree/main/deploy/reference/distributed)
   from the published digests alone, and signs people in through its proxy
   with the whole authorization code flow.
6. Only then does the run tag the images. A run that fails before this leaves
   digests that no tag names.

A manual run of the workflow, and a pull request that changes it, build every
image and push nothing.

The same tag also stages QAuth's SDK packages on npm at the same version, and
attaches the `qauth` command line to the release, in a second workflow behind
its own approval. The images, the packages and the command line of a release
always carry the same version.
