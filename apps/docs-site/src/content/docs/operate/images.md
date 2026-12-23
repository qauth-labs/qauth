---
title: Published images
description: The container images each QAuth release publishes, how to run them by digest, how to verify their signature, provenance and SBOM before you do, and how to build your own image with an AuthMethod plugin added.
sidebar:
  order: 9
lastVerified: '2026-12-23'
---

Each QAuth release publishes two container images, built once from the
release tag by the repository's `release-images` workflow
(`release-images.yml` in the workflows directory):

| Image                                       | What it is                                                                    |
| ------------------------------------------- | ----------------------------------------------------------------------------- |
| `ghcr.io/qauth-labs/qauth/auth-server`      | The authorization server, from `apps/auth-server/Dockerfile`                  |
| `ghcr.io/qauth-labs/qauth/migration-runner` | The program every upgrade runs first, from `apps/migration-runner/Dockerfile` |

Both are `linux/amd64` only for now.

These two are not a whole deployment: a person signs in with a browser only
where a [ceremony app](#the-ceremony-app) runs beside them, and no image of it
is published today.

The developer portal is not published as an image either. Its Dockerfile writes the
auth server's public URL (`VITE_AUTH_SERVER_URL`) into the browser bundle at
build time, so one image could only ever talk to one host. Build it from
source with your own URL, as the [Docker guide](/operate/docker/) shows.

## The ceremony app

The auth server draws no sign-in page. A deployment where people sign in with a
browser also runs a ceremony app under `/ui/*` of the realm's origin
([Reverse proxy](/operate/reverse-proxy/)): the reference app, or a UI of your
own on the [Interaction API](/reference/interaction-api/)
([Hosted UI](/integrate/hosted-ui/#replacing-the-reference-app)). Build the
reference app's image from the checkout of the release you run, and push it to
your own registry:

```bash
git checkout vX.Y.Z
docker build -f apps/ceremony-app/Dockerfile -t registry.example.com/qauth-ceremony-app:X.Y.Z .
```

Build it again at every upgrade, from the new release's tag. The signature,
the provenance and the SBOM below cover the published images only.

## Tags and digests

A release `vX.Y.Z` is tagged `X.Y.Z` and `X.Y`. A release candidate
`vX.Y.Z-rc.N` is tagged only `X.Y.Z-rc.N`, so it never moves a stable tag.
There is no `latest` tag before 1.0.

Tags can move; a digest cannot. Pin the digest that the release's workflow run
lists in its summary, and keep the tag only as a readable comment:

```yaml
services:
  migration-runner:
    image: ghcr.io/qauth-labs/qauth/migration-runner@sha256:<digest> # 0.2.0
  auth-server:
    image: ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest> # 0.2.0
```

In the repository's `docker-compose.yml`, these two lines replace the `build:`
blocks of the same services. Everything else stays the same: the environment,
the keys and the order (the migration runner first, then the server). See
[Upgrades](/operate/upgrades/) for that order on every later version.

## Verify before you run

Every image digest is signed with cosign, keyless, by the release workflow's
own identity. Two attestations are attached to the same digest: build
provenance (SLSA) and an SPDX SBOM. Check all three before you deploy a digest.

The signature, with [cosign](https://docs.sigstore.dev/cosign/) 3.0 or later. The release
workflow signs with cosign 3, which stores the signature in the newer Sigstore bundle format;
cosign 2.x does not look there and reports `no signatures found` for a signed image:

```bash
cosign verify ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/qauth-labs/qauth/.github/workflows/release-images.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The provenance and the SBOM, with the `gh` command-line tool. These need no cosign, and they
check the same signing identity (the release workflow at a tag), so they also serve as the
alternative when cosign 3 is not at hand:

```bash
gh attestation verify oci://ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest> \
  --repo qauth-labs/qauth

gh attestation verify oci://ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest> \
  --repo qauth-labs/qauth --predicate-type https://spdx.dev/Document/v2.3
```

The first command proves which workflow run, commit and tag built the image.
The second shows the packages inside it. Run the same commands for the
`migration-runner` digest.

## The native ML-DSA-65 binding

The auth-server image builds QAuth's native ML-DSA-65 binding for its own
platform (`qauth-crypto-native.linux-x64-musl.node` on `linux/amd64`) and ships
it beside a SHA-256 sidecar. At boot the server hashes the binding, compares
the digest with the sidecar, and only then loads it. One line of the boot log
says which backend signs and verifies ML-DSA-65:

```text
{..., "mlDsaBackend":"native", "binding":"qauth-crypto-native.linux-x64-musl.node",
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
  -c 'find /app/node_modules -name "qauth-crypto-native.*.node.sha256" -exec cat {} +'

gh run download <run id> --repo qauth-labs/qauth --name crypto-native-linux-x64-musl
gh attestation verify qauth-crypto-native.linux-x64-musl.node \
  --repo qauth-labs/qauth \
  --signer-workflow qauth-labs/qauth/.github/workflows/crypto-native.yml \
  --source-ref refs/tags/v<version> \
  --deny-self-hosted-runners
sha256sum qauth-crypto-native.linux-x64-musl.node
```

The run id is the `crypto-native` run of the release tag. The two digests are
equal when both builds used the same base image and toolchain, which a
release's two workflows do when they run from the same tag at the same time.

## Add a plugin to the image

An [AuthMethod plugin](/extend/auth-method-contract/) is an npm package that the server finds by
name at boot, in its own `node_modules`. A process of the `web` role imports it; one that serves only
the admin API reads its manifest, `qauth-plugin.json`, and runs none of its code. Both need the
package, so run the same image for every role. The server never fetches code, so a deployment that uses
a plugin runs its own image: the published one, with the package added on top.

The published `auth-server` image runs QAuth's sources from `/app`, a `pnpm deploy` tree, and
imports a listed plugin from `/app/node_modules/<package name>`. Install the plugin in a build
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
# syntax=docker/dockerfile:1.7
# The QAuth release, by the digest you verified above.
ARG QAUTH_IMAGE=ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest>

# The build stage writes the files the server will run: pin it by digest too.
FROM node:26-alpine@sha256:<digest> AS plugin
WORKDIR /plugin
COPY plugins/package.json plugins/package-lock.json ./
RUN npm ci --omit=dev --omit=peer --install-strategy=nested --ignore-scripts

FROM ${QAUTH_IMAGE}
COPY --from=plugin --chown=nodejs:nodejs \
  /plugin/node_modules/@example/qauth-plugin-corp-sso \
  /app/node_modules/@example/qauth-plugin-corp-sso
```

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

### QAuth's provider plugins

QAuth makes these plugins. Each lives in its own repository and has its own version line, and each
README says which QAuth release a version is for, what to set up at the provider, and the config
members. None is on the first-party list, so each needs `PLUGIN_API_ENABLED=true`. Register the
redirect URI at the provider, once for each host a realm signs in on.

| Provider  | Package                                                                                 | Redirect URI to register                           |
| --------- | --------------------------------------------------------------------------------------- | -------------------------------------------------- |
| GitHub    | [`@qauth-labs/plugin-github`](https://github.com/qauth-labs/plugin-github#readme)       | `https://<realm host>/upstream/github/callback`    |
| Google    | [`@qauth-labs/plugin-google`](https://github.com/qauth-labs/plugin-google#readme)       | `https://<realm host>/upstream/google/callback`    |
| Microsoft | [`@qauth-labs/plugin-microsoft`](https://github.com/qauth-labs/plugin-microsoft#readme) | `https://<realm host>/upstream/microsoft/callback` |
| Apple     | [`@qauth-labs/plugin-apple`](https://github.com/qauth-labs/plugin-apple#readme)         | `https://<realm host>/upstream/apple/callback`     |

Google, Microsoft and Apple are [preset plugins](/extend/preset-plugins/), built on the server's
own OpenID Connect client, so they need QAuth `0.2.3` or later. Apple needs `0.2.4` or later: its
client secret is signed with the key Apple issues, which the operator imports
([Sign in with Apple, step by step](/operate/keys/#sign-in-with-apple-step-by-step)).

## What a release runs

1. A maintainer pushes the tag. A stable tag needs its `## [X.Y.Z]` section in
   `CHANGELOG.md` first, or the workflow stops.
2. The publish jobs wait in the `release` environment until a maintainer
   approves them.
3. Each image is built once, pushed by digest, signed and attested, and its
   digest is written to the run's summary.

A manual run of the workflow, and a pull request that changes it, build both
images and push nothing.

The same tag also stages QAuth's SDK packages on npm at the same version, in a
second workflow behind its own approval. The images and the packages of a
release always carry the same version.
