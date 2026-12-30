/**
 * `auth-server:keys:create`: create one key for a realm, purpose and algorithm
 * (ADR-019 Decision 9, issue #485).
 *
 * Run it on a host that holds the KEK, with the server's own environment: the
 * database (a role that may write the keys, the events and the admin audit log:
 * the owner's, not one process role's in a split deployment), the KEK settings,
 * `SIGNING_ALGORITHM_MODE`, `HYBRID_SIGNING_ENABLED` and `DEFAULT_REALM_NAME`
 * are read from it.
 *
 * ```console
 * pnpm nx run auth-server:keys:create --purpose=token_signing --algorithm=RS256
 * # In the auth-server image, from /app:
 * node keys-create.js --purpose token_signing --algorithm RS256
 * ```
 *
 * It prints the stored key as one JSON line: realm, purpose, algorithm, `kid`,
 * status and the public JWK of a published purpose. No private material is
 * ever printed or returned.
 *
 * It records each key, with the operating-system user, in the realm's admin
 * audit log and as an `admin.change_applied` event, in the transaction that
 * stores it (#1842): a key that cannot be recorded is not stored.
 */
import { userInfo } from 'node:os';

import { databasePlugin } from '@qauth-labs/fastify-plugin-db';
import { bootMlDsaBackend } from '@qauth-labs/fastify-plugin-signer';
import Fastify from 'fastify';

import {
  createRecordedRealmKey,
  keysCreateDependencies,
  KeysCreateUsageError,
  parseKeysCreateArguments,
} from './app/helpers/keys-create';
import { describeKeysRetireError } from './app/helpers/keys-retire';
import { env } from './config/env';

/** The user the command runs as, as the record names it. */
function operatingSystemUser(): string {
  try {
    return userInfo().username;
  } catch {
    return process.env['USER'] ?? 'unknown';
  }
}

async function main(): Promise<void> {
  const input = parseKeysCreateArguments(
    process.argv.slice(2),
    env.DEFAULT_REALM_NAME
  );

  // Only the database: no route, no cache, no listening port.
  const server = Fastify({ logger: { level: 'warn' } });
  try {
    // A new ML-DSA-65 key is made by the backend that signs with it (#1197):
    // the native binding, checked against its checksum, or the TypeScript
    // backend only where ML_DSA_BACKEND=typescript allows it, as in main.ts.
    bootMlDsaBackend({
      log: server.log,
      enabledSignatureAlgorithms: env.enabledSignatureAlgorithms,
      holdsSigner: true,
      setting: env.ML_DSA_BACKEND,
    });
    await server.register(databasePlugin, {
      config: { connectionString: env.DATABASE_URL, pool: { max: 2, min: 0 } },
    });
    await server.ready();

    const created = await createRecordedRealmKey(
      keysCreateDependencies(server, {
        kekEnv: process.env,
        enabledSignatureAlgorithms: env.enabledSignatureAlgorithms,
        hybridSigning: env.HYBRID_SIGNING_ENABLED,
        operatingSystemUser: operatingSystemUser(),
      }),
      input
    );
    for (const key of created) {
      process.stdout.write(
        `${JSON.stringify({
          realm: input.realmName,
          purpose: key.purpose,
          algorithm: key.algorithm,
          kid: key.kid,
          status: key.status,
          pairId: key.pairId,
          ...(key.publicJwk === undefined ? {} : { publicJwk: key.publicJwk }),
        })}\n`
      );
    }
  } finally {
    await server.close();
  }
}

main().catch((error: unknown) => {
  if (error instanceof KeysCreateUsageError) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 2;
    return;
  }
  // A failed query's message carries its parameters, a sealed key among them:
  // only the database's own error is printed.
  process.stderr.write(`keys:create: ${describeKeysRetireError(error)}\n`);
  process.exitCode = 1;
});
