import { createRealmPublicKeysRepository } from '@qauth-labs/infra-db';
import {
  DEFAULT_KEY_ROTATION_SETTINGS,
  keyRotationSettingsFromDays,
  type Signer,
} from '@qauth-labs/server-keys';
import {
  createInProcessSignerWithKeyLists,
  createSlhDsaSigningPool,
  loadKekProvider,
  type SlhDsaQueueFull,
} from '@qauth-labs/server-keys/custody';
import type { FastifyInstance } from 'fastify';
import fp from 'fastify-plugin';

import packageJson from '../../package.json';
import type { SignerPluginOptions } from '../types';
import { checkKeyCustody } from './key-custody-check';
import {
  createRealmKeyProvisioning,
  type RealmKeyProvisioning,
} from './realm-key-provisioning';
import {
  bootRealmKeysByName,
  heldTokenKids,
  warnShortRsaKeys,
} from './realm-keys';
import {
  createRepositoryKekCanaryStore,
  createRepositorySignerKeyStore,
} from './repository-key-stores';
import {
  createScheduledKeyRotation,
  type ScheduledKeyRotation,
} from './scheduled-key-rotation';
import {
  createUpstreamClientKeys,
  type UpstreamClientKeys,
} from './upstream-client-keys';
import { createWebhookSecrets, type WebhookSecrets } from './webhook-secrets';

declare module 'fastify' {
  interface FastifyInstance {
    /**
     * The realm keys' signer (ADR-019 Decision 9). Every signature, every
     * `data_at_rest` encryption and every cookie HMAC secret goes through it.
     * Name the caller's role on each call, `'local'` in a single deployment.
     */
    signer: Signer;
    /**
     * The signer's readiness check (#500): resolves when the KEK provider is
     * usable and unwraps a stored key under each KEK reference in use;
     * rejects otherwise. Each call unwraps afresh and zeroes what it opened.
     */
    checkKeyCustody: () => Promise<void>;
    /**
     * An upstream provider's client-assertion keys (#1073): import a key the
     * provider issued, sealed under this signer's KEK, list them, and switch
     * to the `next` one. The admin API's provider key operations call it; a
     * process that does not hold the signer role decorates it `null`.
     */
    upstreamClientKeys: UpstreamClientKeys | null;
    /**
     * The scheduled rotation of the realms' keys (#542), which the key
     * rotation job runs on the signer role, with the manual rotation (#544)
     * and the emergency retirement (#551) beside it. A process that does not
     * hold the signer role decorates it `null`.
     */
    keyRotation: ScheduledKeyRotation | null;
    /**
     * The signing secrets of the realms' webhook subscriptions (#537):
     * generate a subscription's secret, rotate it with an overlap, end the
     * overlap and delete them, sealed under this signer's KEK. The admin
     * API's webhook operations and the signer role's overlap job call it; a
     * process that does not hold the signer role decorates it `null`.
     */
    webhookSecrets: WebhookSecrets | null;
    /**
     * The keys of a realm the admin API creates (#694): a new realm, or a
     * live realm's paired sandbox, gets its standard keys in the transaction
     * that creates it, sealed under this signer's KEK. A process that does
     * not hold the signer role decorates it `null`.
     */
    realmKeyProvisioning: RealmKeyProvisioning | null;
  }
}

/**
 * The signer's wiring (issue #464): load the KEK provider, read keys through
 * the database repositories, and decorate the instance with the in-process
 * signer.
 *
 * This project is the only one, beside `@qauth-labs/server-keys` itself, that
 * may import `@qauth-labs/server-keys/custody`, the KEK provider and envelope
 * API (.oxlintrc.json). Everything else signs through `fastify.signer`.
 *
 * Registering it loads the KEK: outside production an unset KEK falls back to
 * the published development KEK with a warning, and `NODE_ENV=production`
 * refuses to start without one (`loadKekProvider`). Nothing is read from the
 * database until the first signature, unless `realmKeysBoot` is set: then the
 * key boot step (#485) runs in an `onReady` hook, so before the server
 * listens, and a refusal rejects `ready()`. Register the plugin after the
 * default realm's boot step, whose `onReady` hook creates the realm.
 *
 * It also decorates the scheduled key rotation (`keyRotation`, #542) with the
 * windows of `keyRotation`; windows it refuses, such as a period shorter than
 * the pre-publication window, fail the registration.
 *
 * @example
 * ```typescript
 * await fastify.register(signerPlugin, {
 *   db: fastify.db,
 *   kekEnv: process.env,
 *   enabledSignatureAlgorithms: cryptoEnv.enabledSignatureAlgorithms,
 *   hybridSigning: cryptoEnv.HYBRID_SIGNING_ENABLED,
 * });
 *
 * const token = await fastify.signer.signJws('local', {
 *   realmId,
 *   purpose: 'token_signing',
 *   typ: 'at+jwt',
 *   claims: { sub, aud, iat, exp },
 * });
 * ```
 */
export const signerPlugin = fp<SignerPluginOptions>(
  async (fastify: FastifyInstance, options: SignerPluginOptions) => {
    const kekProvider = await loadKekProvider({
      env: options.kekEnv,
      warn: ({ variable, message }) => fastify.log.warn({ variable }, message),
    });
    // A provider may keep a backend session alive, such as a Vault token it
    // renews: release it with the server.
    fastify.addHook('onClose', async () => {
      await kekProvider.close?.();
    });

    // The token keys the key variables hold (#1195): the boot step finds
    // them, and the scheduled rotation never moves their realm.
    let heldKids: ReadonlySet<string> = new Set();
    if (options.realmKeysBoot !== undefined) {
      const settings = options.realmKeysBoot;
      fastify.addHook('onReady', async () => {
        const result = await bootRealmKeysByName(
          {
            db: options.db,
            kekProvider,
            enabledSignatureAlgorithms: options.enabledSignatureAlgorithms,
            hybridSigning: options.hybridSigning,
            log: fastify.log,
          },
          {
            ...settings,
            // The set a realm moves to is published for the rotation's window.
            prepublishMs:
              settings.prepublishMs ??
              (options.keyRotation === undefined
                ? DEFAULT_KEY_ROTATION_SETTINGS
                : keyRotationSettingsFromDays(options.keyRotation)
              ).prepublishMs,
          }
        );
        heldKids = heldTokenKids(result);
        // RSA keys shorter than 3072 bits are accepted, with a warning (#1251).
        await warnShortRsaKeys(
          {
            realmPublicKeys: createRealmPublicKeysRepository(options.db),
            log: fastify.log,
          },
          { realmName: settings.realmName, result }
        );
      });
    }

    const canaries = createRepositoryKekCanaryStore(options.db);
    fastify.decorate('checkKeyCustody', () =>
      checkKeyCustody(kekProvider, canaries)
    );

    // The pool of the hash-based signatures (#1248): with hybrid signing on,
    // a key set with an SLH-DSA key signs its third signature there, off the
    // event loop. Its threads start at its first signature.
    const hashBasedSigner =
      options.hybridSigning === true &&
      options.enabledSignatureAlgorithms.includes('SLH-DSA-SHA2-128f')
        ? createSlhDsaSigningPool({
            threads: options.hashBasedSigningThreads ?? 1,
            onQueueFull: queueFullLog(fastify),
          })
        : undefined;
    if (hashBasedSigner !== undefined) {
      // Shutdown drains it: refuses new signatures, finishes the queued
      // ones, then ends its threads.
      fastify.addHook('onClose', async () => {
        await hashBasedSigner.close();
      });
    }

    const { signer, keyLists } = createInProcessSignerWithKeyLists({
      store: createRepositorySignerKeyStore(options.db),
      kekProvider,
      enabledSignatureAlgorithms: options.enabledSignatureAlgorithms,
      hybridSigning: options.hybridSigning,
      ...(hashBasedSigner === undefined ? {} : { hashBasedSigner }),
      ...(options.keyCacheSize !== undefined
        ? { keyCacheSize: options.keyCacheSize }
        : {}),
      ...(options.refreshIntervalMs !== undefined
        ? { refreshIntervalMs: options.refreshIntervalMs }
        : {}),
      ...(options.keyDenylist !== undefined
        ? { keyDenylist: options.keyDenylist }
        : {}),
    });

    fastify.decorate<UpstreamClientKeys | null>(
      'upstreamClientKeys',
      createUpstreamClientKeys({
        db: options.db,
        kekProvider,
        enabledSignatureAlgorithms: options.enabledSignatureAlgorithms,
        hybridSigning: options.hybridSigning,
        // A committed import or switch reaches this process's signer at once
        // (#1122); the key lists stay here, off the decorated signer.
        signerKeyLists: keyLists,
      })
    );

    fastify.decorate<WebhookSecrets | null>(
      'webhookSecrets',
      createWebhookSecrets({
        db: options.db,
        kekProvider,
        enabledSignatureAlgorithms: options.enabledSignatureAlgorithms,
        hybridSigning: options.hybridSigning,
      })
    );

    fastify.decorate<RealmKeyProvisioning | null>(
      'realmKeyProvisioning',
      createRealmKeyProvisioning({
        kekProvider,
        enabledSignatureAlgorithms: options.enabledSignatureAlgorithms,
        hybridSigning: options.hybridSigning,
        log: fastify.log,
      })
    );

    fastify.decorate<ScheduledKeyRotation | null>(
      'keyRotation',
      createScheduledKeyRotation({
        db: options.db,
        kekProvider,
        enabledSignatureAlgorithms: options.enabledSignatureAlgorithms,
        hybridSigning: options.hybridSigning,
        ...(options.keyRotation !== undefined
          ? { days: options.keyRotation }
          : {}),
        ...(options.refreshIntervalMs !== undefined
          ? { signerRefreshIntervalMs: options.refreshIntervalMs }
          : {}),
        heldKids: () => heldKids,
      })
    );

    fastify.decorate('signer', signer);
  },
  { name: packageJson.name }
);

/** How long one full queue is logged once, in ms. */
const QUEUE_FULL_LOG_INTERVAL_MS = 10_000;

/**
 * The log line of a full signing-pool queue (#1248): an `error`, with the
 * event name `pqc_hbs_signing_queue_full` for an operator's alert, at most
 * once per realm and calling service role every {@link QUEUE_FULL_LOG_INTERVAL_MS}, with the count of
 * the refusals since the last line.
 */
function queueFullLog(
  fastify: FastifyInstance
): (event: SlhDsaQueueFull) => void {
  const lines = new Map<string, { readonly at: number; suppressed: number }>();
  return (event) => {
    const at = Date.now();
    const key = `${event.realmId} ${event.caller}`;
    const last = lines.get(key);
    if (last !== undefined && at - last.at < QUEUE_FULL_LOG_INTERVAL_MS) {
      last.suppressed += 1;
      return;
    }
    // Lines older than the interval no longer hold anything back.
    for (const [name, line] of lines) {
      if (at - line.at >= QUEUE_FULL_LOG_INTERVAL_MS) lines.delete(name);
    }
    lines.set(key, { at, suppressed: 0 });
    fastify.log.error(
      {
        event: 'pqc_hbs_signing_queue_full',
        realmId: event.realmId,
        caller: event.caller,
        queued: event.queued,
        capacity: event.capacity,
        closing: event.closing,
        expired: event.expired,
        suppressed: last?.suppressed ?? 0,
      },
      event.closing && !event.expired
        ? 'Refused a hybrid token: the SLH-DSA signing pool is closing for shutdown'
        : event.expired
          ? 'Refused a hybrid token: it waited too long for an SLH-DSA signing thread (raise PQC_HBS_SIGNING_THREADS or add signer nodes)'
          : "Refused a hybrid token: the realm's SLH-DSA signing queue is full (raise PQC_HBS_SIGNING_THREADS or add signer nodes)"
    );
  };
}
