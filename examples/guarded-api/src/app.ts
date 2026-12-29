/**
 * An API guarded by `@qauth-labs/resource-guard`: a small notes service whose
 * routes take QAuth access tokens, Bearer or DPoP-bound, and answer only for
 * the scopes each route needs.
 *
 * `server.ts` runs it; the end-to-end test in `examples/e2e` runs the same
 * `buildGuardedApi` against the Docker Compose stack.
 */
import { resourceGuardPlugin } from '@qauth-labs/resource-guard/fastify';
import Fastify, { type FastifyInstance } from 'fastify';

export interface GuardedApiOptions {
  /**
   * This API's own URL, as clients name it in `resource=` and as QAuth puts
   * it in the token's `aud`: `http://localhost:4000`, or
   * `https://notes.example.com` in production.
   */
  readonly resource: string;
  /** The QAuth realm's issuer, exactly as its discovery document names it. */
  readonly issuer: string;
  /** Fastify's logger: on in `server.ts`, off in tests. */
  readonly logger?: boolean;
}

/** One note, as the API keeps it. */
interface Note {
  readonly id: number;
  readonly text: string;
  /** The user the note belongs to: the token's `sub`. */
  readonly owner: string;
}

export async function buildGuardedApi(
  options: GuardedApiOptions
): Promise<FastifyInstance> {
  const app = Fastify({ logger: options.logger ?? false });

  await app.register(resourceGuardPlugin, {
    resource: options.resource,
    authorizationServer: options.issuer,
    // What the protected resource metadata advertises, and what a 401
    // without a token names: a client learns here which scopes to ask for.
    scopesSupported: ['notes:read', 'notes:write'],
    // Bearer tokens and DPoP-bound ones (RFC 9449). Use 'required' once every
    // client of the API binds its tokens.
    dpop: 'accept',
  });

  const notes: Note[] = [];

  // Who called: the token's subject, the client it was issued to, and, for a
  // delegated token (RFC 8693), the chain of actors, the current one first.
  app.get('/whoami', { preHandler: app.requireBearer }, async (request) => {
    const claims = request.tokenClaims;
    if (claims === undefined)
      throw new Error('requireBearer ran, so the claims are set');
    return {
      sub: claims.sub,
      clientId: claims.clientId,
      scopes: claims.scopes,
      actors: claims.actors.map((actor) => actor.sub),
      dpopBound: claims.cnf !== undefined,
      issuedAt: claims.issuedAt,
    };
  });

  app.get(
    '/notes',
    { preHandler: app.requireScopes('notes:read') },
    async (request) => {
      const owner = request.tokenClaims?.sub;
      return { notes: notes.filter((note) => note.owner === owner) };
    }
  );

  app.post<{ Body: { text?: unknown } }>(
    '/notes',
    { preHandler: app.requireScopes('notes:write') },
    async (request, reply) => {
      const owner = request.tokenClaims?.sub;
      const text = request.body?.text;
      if (
        owner === undefined ||
        typeof text !== 'string' ||
        text.length === 0
      ) {
        return reply.code(400).send({ error: 'a note needs a text' });
      }
      const note: Note = {
        id: notes.length + 1,
        text: text.slice(0, 500),
        owner,
      };
      notes.push(note);
      return reply.code(201).send(note);
    }
  );

  return app;
}
