# distributed-e2e

The end-to-end test of the [reference distributed deployment](../../deploy/reference/distributed/README.md)
(#543, ADR-019 Decisions 8 and 9). Each suite starts the deployment with Docker Compose, as
operators run it, checks it from outside and removes it:

| Suite                                       | What it checks                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/suites/deployment.distributed.test.ts` | Each node's `/ready` checks; 421 for an unknown host and no `/metrics` through the proxy; only the signer's database user reads `realm_keys`; cookie keys for a web certificate, not an api one; api refuses to boot with the KEK or a private key; a sign-in at web-1, the code exchanged at api, the tokens verified against every node's JWKS; the session found at web-2; byte-identical discovery and JWKS; a node with another `HYBRID_SIGNING_ENABLED` refused; a signer outage (503 for issuance, JWKS and userinfo still served) and the recovery. |
| `src/suites/rotation.distributed.test.ts`   | With rotation windows of seconds, a token signed before the rotation still verifies after it, and the browser is not asked to sign in again.                                                                                                                                                                                                                                                                                                                                                                                                                |

The suites use the deployment's own files and scripts unchanged. `compose.e2e.yml` adds what a
test needs (Mailpit, published ports, raised rate limits), and `compose.rotation.yml` the short
rotation windows.

## Run it

```bash
pnpm nx run distributed-e2e:test-integration
```

It needs Docker with Compose 2.24 or later, and `openssl`. It builds the auth-server and
migration-runner images from the checkout first; to run published images instead, name both:

```bash
QAUTH_E2E_AUTH_SERVER_IMAGE=ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest> \
QAUTH_E2E_MIGRATION_RUNNER_IMAGE=ghcr.io/qauth-labs/qauth/migration-runner@sha256:<digest> \
  pnpm nx run distributed-e2e:test-integration
```

A suite takes several minutes; the rotation suite waits for a real rotation. Without Docker the
suites skip, except on CI, where they fail.

| Variable                            | Default     | What it does                                                       |
| ----------------------------------- | ----------- | ------------------------------------------------------------------ |
| `QAUTH_E2E_KEEP`                    | unset       | `1` leaves each deployment running after its suite, to look at it. |
| `QAUTH_E2E_NETWORK_PREFIX`          | `10.231.90` | The first three octets of the deployment suite's Docker network.   |
| `QAUTH_E2E_ROTATION_NETWORK_PREFIX` | `10.231.91` | The same, for the rotation suite.                                  |
| `QAUTH_INTEGRATION_SHARD`           | unset       | `<index>/<count>`: run only this shard's suites, as CI's legs do.  |

## On CI

CI's `integration` job runs the `test-integration` target when a pull request changes what the
suites cover: this project, the deployment and proxy files, the images, and the parts of the
auth server, the signer, the configuration and the database grants the deployment relies on (the
target's `inputs` in `project.json`). The job's three legs split the suites: the deployment suite
runs on the first, the rotation suite on the second. The target runs alone on its leg
(`parallelism: false`), so the other integration suites' containers do not compete with the
deployment's ten.

The `Distributed deployment (nightly)` workflow (`distributed-e2e-nightly.yml`) runs every suite
on main each night at 02:41 UTC, and by hand. It catches a change the target's inputs leave out,
such as a dependency update.

The project's unit tests (`src/**/*.test.ts`, without Docker) run with the fast suite.
