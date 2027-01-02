import type {
  CredentialAdapterResource,
  VendedCredential,
} from '@qauth-labs/plugin-sdk/credential-adapter';
import { credentialAdapterErrorCode } from '@qauth-labs/plugin-sdk/credential-adapter';
import { readCredentialAdapterAnswer } from '@qauth-labs/plugin-sdk/host';
import type { CredentialRefusalReason } from '@qauth-labs/shared-validation';

import {
  type AdapterContext,
  type AdapterContextParts,
  AdapterSetupError,
  createAdapterContext,
} from './adapter-context';
import type { CredentialRequest, WithheldCredential } from './vend';

/**
 * THE PLATFORM OF ONE REQUEST, through its adapter (#1657, #1716). Nothing an adapter
 * answers is taken as it is: it is held to the contract, and a credential to what was
 * asked for. Whatever goes wrong there is a refusal, and never a credential.
 */

/** A credential the platform gave that is not handed out. */
export interface HeldCredential {
  readonly credential: string;
  readonly upstreamGrantId: string;
  /** `null` when it came in an answer that cannot be read. */
  readonly expiresAt: number | null;
}

/** What became of a request at the platform. */
export type Made =
  | {
      /** What was asked for and no more, in a form its holder can use. */
      readonly credential: VendedCredential;
      readonly upstreamGrantId: string;
    }
  | {
      readonly refused: CredentialRefusalReason;
      /** What the platform gave all the same. The caller deletes it. */
      readonly held?: HeldCredential;
    };

/**
 * How many resources are asked about at once: what the egress client lets run for one
 * host. It refuses calls that find too many waiting, and the contract allows 32.
 */
const READS_AT_ONCE = 2;

export interface Platform {
  /** Get the credential the request asks for. It rejects for nothing the platform does. */
  make(): Promise<Made>;
  /**
   * Delete a credential that is not handed out; when it was deleted, or `null` when it
   * was not. `which` names it for the log.
   */
  delete(
    credential: string,
    which: Omit<WithheldCredential, 'deletedAt'>
  ): Promise<number | null>;
}

/** Open the platform for `request`; `undefined` when the adapter cannot work with the identity. */
export function openPlatform(
  request: CredentialRequest,
  parts: Omit<AdapterContextParts, 'realmName'>
): Platform | undefined {
  const { adapter } = request;
  const { identity, now } = parts;
  const log = parts.log;
  let opened: AdapterContext;
  try {
    opened = createAdapterContext(adapter, {
      ...parts,
      realmName: request.realm.name,
    });
  } catch (error) {
    log.error(
      {
        adapter: adapter.name,
        // Any other error is of the adapter's own code, and may quote the config.
        problem:
          error instanceof AdapterSetupError ? error.message : nameOf(error),
      },
      'the credential adapter cannot work with the identity of the realm'
    );
    return undefined;
  }
  const { context, origins } = opened;

  /** What a call of the adapter failed with, as far as a log may have it. */
  const failure = (error: unknown) => {
    const code = credentialAdapterErrorCode(error);
    return {
      adapter: adapter.name,
      code: code ?? 'unknown',
      // The contract keeps secrets out of the messages of its own errors alone.
      error:
        code !== undefined && error instanceof Error
          ? opened.censored(error.message)
          : nameOf(error),
    };
  };

  const deleteCredential: Platform['delete'] = async (credential, which) => {
    if (!adapter.deletable) {
      log.warn(
        { adapter: adapter.name, ...which },
        'a credential that was not handed out works until it expires: its platform cannot delete one'
      );
      return null;
    }
    try {
      await adapter.deleteCredential(credential, context);
      return now();
    } catch (error) {
      log.error(
        { ...failure(error), ...which },
        'a credential that was not handed out could not be deleted: it works until it expires'
      );
      return null;
    }
  };

  /** The place of each resource, each once: two spellings of one are one place. */
  const placesOf = async (
    locations: readonly string[]
  ): Promise<CredentialAdapterResource[]> => {
    const placeOf = async (location: string) => {
      const answer = await adapter.resolveResource(location, context);
      const read = readCredentialAdapterAnswer('resolveResource', answer);
      if ('problems' in read) throw new UnreadableAnswerError();
      return read.answer;
    };
    const asked = [...new Set(locations)];
    const places: CredentialAdapterResource[] = [];
    for (let next = 0; next < asked.length; next += READS_AT_ONCE)
      places.push(
        ...(await Promise.all(
          asked.slice(next, next + READS_AT_ONCE).map(placeOf)
        ))
      );
    return [...new Map(places.map((place) => [place.id, place])).values()];
  };

  /** What `credential` is that was not asked for, or cannot be used. */
  const problemsOf = (
    { resourceIds, permissions, expiresAt, usage }: VendedCredential,
    places: readonly CredentialAdapterResource[]
  ): string[] => {
    const { deletion } = usage;
    const implied = adapter.impliedPermissions ?? [];
    const found: [boolean, string][] = [
      [
        !isWithin(
          resourceIds,
          places.map(({ id }) => id)
        ),
        'it reaches more than was asked for',
      ],
      [
        !isWithin(permissions, [...request.permissions, ...implied]),
        'it may do more than was asked for',
      ],
      [expiresAt <= now(), 'it has expired'],
      [
        (deletion !== null) !== adapter.deletable,
        'it does not say how it is deleted as its adapter does',
      ],
      [
        deletion !== null && !origins.has(new URL(deletion.url).origin),
        'it is deleted at an origin its adapter does not name',
      ],
    ];
    return found.flatMap(([isSo, problem]) => (isSo ? [problem] : []));
  };

  return {
    delete: deleteCredential,

    async make() {
      try {
        const places = await placesOf(request.resources);
        const [installationId, ...others] = new Set(
          places.map((place) => place.installationId)
        );
        if (installationId === undefined || others.length > 0)
          return { refused: 'several_installations' };
        const answer: unknown = await adapter.vend(
          {
            resources: places,
            permissions: [...new Set(request.permissions)],
            identity: { upstreamId: identity.upstreamId },
          },
          context
        );
        const read = readCredentialAdapterAnswer('vend', answer);
        if ('problems' in read) {
          log.error(
            { adapter: adapter.name, problems: read.problems },
            'the credential adapter answered outside its contract'
          );
          const held = (answer as { credential?: unknown } | null | undefined)
            ?.credential;
          if (typeof held === 'string') opened.keepOut(held);
          return {
            refused: 'upstream_unavailable',
            ...(typeof held === 'string'
              ? {
                  held: {
                    credential: held,
                    upstreamGrantId: installationId,
                    expiresAt: null,
                  },
                }
              : {}),
          };
        }
        opened.keepOut(read.answer.credential);
        const made = { upstreamGrantId: installationId };
        const problems = problemsOf(read.answer, places);
        if (problems.length === 0) return { ...made, credential: read.answer };
        log.error(
          { adapter: adapter.name, problems },
          'the platform gave a credential that is not handed out'
        );
        const { credential, expiresAt } = read.answer;
        return {
          refused: 'upstream_unavailable',
          held: { ...made, credential, expiresAt },
        };
      } catch (error) {
        log.warn(failure(error), 'the platform gave no credential');
        return { refused: 'upstream_unavailable' };
      }
    },
  };
}

/** An adapter answered something else than its contract asks. */
class UnreadableAnswerError extends Error {
  override readonly name = 'UnreadableAnswerError';
}

/** What a log may have of an error whose words may quote anything. */
const nameOf = (error: unknown): string =>
  error instanceof Error ? error.name : typeof error;

const isWithin = (
  granted: readonly string[] | 'all',
  asked: readonly string[]
): boolean =>
  granted !== 'all' && granted.every((entry) => asked.includes(entry));
