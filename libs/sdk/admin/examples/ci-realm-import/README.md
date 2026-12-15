# Example: apply a realm file from CI

A CI job that keeps a realm in step with a realm file in its repository. It
signs in as a service account with its CI platform's workload token (no
stored secret), plans the import, applies exactly that plan, and when the plan
holds a security change, waits for a human admin to approve it before it
applies it.

- `src/apply-realm-file.ts`: plan, apply, wait for the approval, apply again.
- `src/main.ts`: the job's entry point, with its CI platform's workload token.
- `src/apply-realm-file.test.ts`: the flow against a stand-in for QAuth
  (`src/fake-admin.ts`), run with `node --test`.

QAuth's release workflow builds and runs this example against the packed SDK in
an empty project (`scripts/sdk-release/smoke.mjs`), so it stays a project that
installs, type-checks and passes its test.

## In your own repository

Copy `src/` and `tsconfig.json`, and add a `package.json` like this one:

```json
{
  "name": "realm-ci",
  "private": true,
  "type": "module",
  "scripts": {
    "build": "tsc -p tsconfig.json",
    "test": "npm run build && node --test dist/apply-realm-file.test.js"
  },
  "dependencies": {
    "@qauth-labs/admin": "0.4.0"
  },
  "devDependencies": {
    "@types/node": "^22.0.0",
    "typescript": "^5.9.0"
  }
}
```

Run `npm install --ignore-scripts` once and commit the `package-lock.json` it
writes: the workflow installs with `npm ci`, which needs it.

Use the `@qauth-labs/admin` release of your QAuth server: the package carries
QAuth's version, and its operations are those of the admin API that release
serves (`ADMIN_API_VERSION`).

## Set up QAuth

In the operator realm:

1. Create a service account for the job, and grant it the role the import
   needs on the target realm, as in
   [Service accounts](https://docs.qauth.dev/operate/service-accounts/).
2. Trust the CI platform: add an entry to the realm policy
   `admin.workloadIssuers` with the platform's issuer, the audience the job
   asks for, the subject that names this repository and branch, and the
   service account
   ([CI token exchange](https://docs.qauth.dev/operate/ci-token-exchange/)).

## A workflow

An example for GitHub Actions; any CI platform that issues OpenID Connect
workload tokens works the same way (`src/main.ts`).

```yaml
# Example, GitHub Actions: .github/workflows/realm.yml
name: realm
on:
  push:
    branches: [main]
    paths: [realms/acme.json]

jobs:
  apply:
    runs-on: ubuntu-latest
    # The job asks its CI platform for a workload token; it stores no QAuth secret.
    permissions:
      contents: read
      id-token: write
    # An approval lives 5 minutes; the job waits for it.
    timeout-minutes: 10
    # Every step of this job can ask for a workload token: pin each action by
    # its commit, and install without running the dependencies' scripts.
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0
        with:
          node-version: 22
      - run: npm ci --ignore-scripts && npm run build
      - run: node dist/main.js realms/acme.json
        env:
          QAUTH_ISSUER: https://auth.example.com
          QAUTH_ADMIN_URL: https://admin.auth.example.com
          QAUTH_REALM_ID: 0199f2b4-0000-7000-8000-00000000a001
          QAUTH_WORKLOAD_AUDIENCE: https://auth.example.com/ci
```

When the plan needs an approval, the job's log shows the approval page:

```text
plan sha256:2f1c0a7e…: 3 change(s), a human must approve it
waiting for an approval until 2026-12-15T09:05:00.000Z: https://auth.example.com/approvals/…
approved: applying plan sha256:2f1c0a7e…
applied plan sha256:2f1c0a7e… to realm 0199f2b4-0000-7000-8000-00000000a001
```

An admin of the realm opens it, reads the change and the reason, and approves
it with their own factor. When nobody approves within the wait, or an
approver declines, the job fails with an `ApprovalError` and nothing is
applied. A plan whose changes are all ordinary writes applies at once.

The job's output never holds a token or a proof: the SDK's errors leave them
out, and the example prints only the plan, the approval page and the result.

A realm file that creates a client that authenticates with a secret
(`client_secret_basic`, `client_secret_post`) gets that secret from QAuth
once: QAuth stores only its hash. Set `QAUTH_CLIENT_SECRETS_FILE` to a new
file, such as one under the runner's temporary directory, and the job writes
the secrets there, readable by its user alone, never to its log; a later step
of yours moves them to your secret store. Without it, the job refuses such a
plan before it applies anything.
