import type {
  CredentialAnswer,
  CredentialDecision,
} from '@qauth-labs/fastify-plugin-credential-service';
import {
  JWTExpiredError,
  JWTInvalidError,
  NotFoundError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import {
  boundedArray,
  type CredentialRefusalReason,
  exactString,
  isCredentialRefusalCode,
} from '@qauth-labs/shared-validation';
import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyReply,
  FastifyRequest,
} from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../../config/env';
import { rfc3339 } from '../../api-conventions/time';
import { recorded } from '../../helpers/agent-task';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import {
  findCredentialHolder,
  readShownToken,
  type ShownToken,
} from '../../helpers/credential-caller';
import { createCredentialLimits } from '../../helpers/credential-limits';
import { CredentialRefusedError } from '../../helpers/credential-refused-error';
import { requestRealm } from '../../helpers/request-realm';

/**
 * THE CREDENTIAL SERVICE (ADR-014 §9, ADR-016 §3, #1716): a node of an Authority Tree
 * exchanges one of its own tokens for a short-lived credential of an outside platform,
 * at `POST /credentials/v1-rc.0/{adapter}`. Registered only while
 * `AUTHORITY_TREE_ENABLED` is on.
 *
 * It is the one endpoint that turns a token that only its holder can use into a
 * credential that anybody can who has it. So the token is for this service alone, and
 * is never taken as `Bearer`. What the credential may do is decided from it before the
 * platform is asked, and every request whose token and proof check out leaves one row
 * in `credential_vends`. A request without them, one over a limit and one that a store
 * cannot answer for now leave none.
 *
 * The rules are `@qauth-labs/server-credential-service`'s. Here are who asks
 * (`helpers/credential-caller.ts`), the limits, the record and the answer.
 */
export const autoPrefix = '/credentials/v1-rc.0';

/** The largest request: both lists full of the longest entries, with room to spare. */
const BODY_LIMIT_BYTES = 32 * 1024;
/** How many entries each list takes, as an object of `authorization_details`. */
const MAX_ENTRIES = 32;

/** A list as an agent's rights have one. An empty one is refused once it is known who sent it. */
const entries = (maxLength: number, description: string) =>
  boundedArray(
    z.array(z.string().regex(exactString(maxLength))),
    MAX_ENTRIES
  ).meta({ description });

const bodySchema = z.strictObject({
  resources: entries(
    512,
    'Where the credential is to work: 1 to 32 places, each as an object of the token’s `authorization_details` has it in `locations`. All of one installation of the server’s identity on the platform.'
  ),
  permissions: entries(
    128,
    'What it is to do there: 1 to 32 permissions, each as the same object has it in `actions`.'
  ),
});

const answerSchema = z.object({
  credential: z.string().meta({
    description:
      'The credential of the platform. Whoever has it can use it: keep it in memory, and out of logs.',
  }),
  expiresAt: z.iso.datetime().meta({
    description: 'When the platform stops taking it.',
  }),
  credentialId: z.uuid().meta({
    description:
      'The id under which the server’s record has the credential. It confers nothing.',
  }),
  upstreamGrantId: z.string().meta({
    description:
      'The platform’s id of the grant the credential came from, such as the installation of an app.',
  }),
  usage: z
    .object({
      gitUsername: z.string().nullable().meta({
        description:
          'The user name that goes with the credential as the password for `git` over https; `null` for a platform without git.',
      }),
      deletion: z
        .object({ method: z.enum(['DELETE', 'POST']), url: z.url() })
        .nullable()
        .meta({
          description:
            'The call that deletes the credential, sent with the credential as `Authorization: Bearer`. `null` where the platform has none: the credential then works until it expires, whatever is revoked here.',
        }),
    })
    .meta({ description: 'How its holder uses it.' }),
});

/** What a token that gets nothing here is told, whatever the cause: the record has it. */
const NOT_TAKEN = 'The access token is not one this service takes';

const credentialRoutes: FastifyPluginAsync = async (fastify) => {
  // Off, the path answers as one that does not exist.
  if (!env.AUTHORITY_TREE_ENABLED) return;
  const limits = createCredentialLimits(fastify);

  fastify.withTypeProvider<ZodTypeProvider>().post(
    '/:adapter',
    {
      bodyLimit: BODY_LIMIT_BYTES,
      config: {
        surface: 'api',
        dpopOnly: true,
        // Counted in the hook below, which answers 503 while the store is down.
        rateLimit: false,
      },
      onRequest: limits.byAddress,
      schema: {
        description:
          'Exchange an access token of an Authority Tree for a short-lived credential of an outside platform. The token is a DPoP-bound one whose only audience is `urn:qauth:aud:credentials:v1-rc.0`, sent under `Authorization: DPoP` with a proof for this request; an agent gets one by narrowing its own. The credential can do what was asked for and no more, which has to be within one object of the token’s `authorization_details` and within what its agent type is registered for at this adapter now. Every request with a valid token and proof that is granted or refused is recorded, and none that is answered 429, 500 or 503. 403 and 502 say in `code` what stands in the way. 503 says nothing of the token: send the request again after `Retry-After`, with a new proof. 404 when no adapter of this name is loaded.',
        tags: ['Agent'],
        security: [{ dpopAuth: [] }],
        'x-qauth-stability': 'experimental',
        'x-qauth-errors': [400, 401, 403, 404, 422, 429, 502, 503],
        params: z.object({
          adapter: z.string().meta({
            description:
              'The name of the credential adapter, as the rights of an agent type have it.',
          }),
        }),
        body: bodySchema,
        response: { 200: answerSchema },
      },
    },
    async (request, reply) => {
      const loaded = fastify.credentialService.adapters.get(
        request.params.adapter
      );
      if (loaded === undefined)
        throw new NotFoundError('Credential adapter', request.params.adapter);
      const token = await readShownToken(fastify, request);
      await limits.byClientAndTree(request, reply, token);

      const answer = await limits.inTurn(request, reply, () =>
        answerCredentialRequest(fastify, request, reply, {
          token,
          adapter: loaded.adapter,
          asked: request.body,
        })
      );
      if (answer.decision === 'refused') throw refusalError(answer.reason);
      const { credential, granted } = answer;
      reply.header('Cache-Control', 'no-store').header('Pragma', 'no-cache');
      return {
        credential: credential.credential,
        expiresAt: rfc3339(granted.expiresAt),
        credentialId: granted.credentialId,
        upstreamGrantId: granted.upstreamGrantId,
        usage: credential.usage,
      };
    }
  );
};
export default credentialRoutes;

/**
 * Why a token is refused that any client of the realm can show, whether it is an agent or
 * not. What such a request asked for is left out of the record, which it could fill.
 */
const NOT_OF_THIS_SERVICE: ReadonlySet<CredentialRefusalReason> = new Set([
  'token_for_another_audience',
  'token_unknown',
]);

type CredentialServiceOf = FastifyInstance['credentialService'];

/** Decide the request of whoever showed `token`, and record it once, whatever becomes of it. */
async function answerCredentialRequest(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  {
    token,
    adapter,
    asked,
  }: {
    readonly token: ShownToken;
    readonly adapter: Parameters<CredentialServiceOf['vend']>[0]['adapter'];
    readonly asked: z.infer<typeof bodySchema>;
  }
): Promise<CredentialAnswer> {
  const realm = requestRealm(request);
  const { jti, treeId, clientId, jkt } = token;
  const log = request.log.child({ adapter: adapter.name, jti, treeId });
  const recordFor =
    (agentId: string | null, { resources, permissions } = asked) =>
    async (decision: CredentialDecision): Promise<void> => {
      const made =
        decision.decision === 'granted' ? decision : decision.withheld;
      const reason = decision.decision === 'refused' ? decision.reason : null;
      await fastify.repositories.credentialVends.insert({
        jti,
        treeId,
        realmId: realm.id,
        clientId,
        jkt,
        agentId,
        adapter: adapter.name,
        // An agent wrote them: a place it names may hold a credential of its own.
        resources: recorded(resources),
        permissions: recorded(permissions),
        decision: decision.decision,
        reason,
        credentialId: made?.credentialId ?? null,
        upstreamGrantId: made?.upstreamGrantId ?? null,
        issuedAt: Date.now(),
        expiresAt: made?.expiresAt ?? null,
        deletedAt:
          decision.decision === 'refused'
            ? (decision.withheld?.deletedAt ?? null)
            : null,
      });
      log.info(
        {
          decision: decision.decision,
          reason,
          credentialId: made?.credentialId,
        },
        'a request for a credential was decided'
      );
    };

  const holder = await findCredentialHolder(fastify, realm, token);
  if ('refused' in holder) {
    const { refused, agentId } = holder;
    const record = NOT_OF_THIS_SERVICE.has(refused)
      ? recordFor(agentId, { resources: [], permissions: [] })
      : recordFor(agentId);
    await record({ decision: 'refused', reason: refused });
    return { decision: 'refused', reason: refused };
  }
  return fastify.credentialService.vend(
    { ...holder, ...asked, adapter, realm },
    {
      log,
      holderNow: () => findCredentialHolder(fastify, realm, token),
      // Not the request: one with a body closes once its body is read.
      isCallerGone: () => reply.raw.destroyed,
      record: recordFor(holder.agentId),
    }
  );
}

/** What a refused request is answered. */
function refusalError(reason: CredentialRefusalReason): Error {
  if (isCredentialRefusalCode(reason))
    return new CredentialRefusedError(reason);
  switch (reason) {
    case 'empty_list':
      return new UnprocessableContentError(
        ['/resources', '/permissions'].map((pointer) => ({
          pointer,
          message: 'must name at least one',
        })),
        'A credential is for named resources and permissions: neither list may be empty.'
      );
    case 'several_installations':
      return new UnprocessableContentError(
        [
          {
            pointer: '/resources',
            message: 'must all be of one installation',
          },
        ],
        'One credential reaches the resources of one installation. Ask for one for each.'
      );
    case 'token_expired':
      return new JWTExpiredError();
    case 'caller_gone':
      // For the log alone, as nobody is there to read it.
      return new TemporarilyUnavailableError(1, { reason });
    default:
      return new JWTInvalidError(NOT_TAKEN);
  }
}
