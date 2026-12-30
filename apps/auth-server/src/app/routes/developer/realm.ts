import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { familyTokenSecurity } from '../../api-conventions/family-documents';
import {
  ENVIRONMENTS,
  parseEnvironment,
} from '../../helpers/environment-policy';
import { familyOperation } from '../../helpers/family-token';
import { requestRealm } from '../../helpers/request-realm';
import { flowTestEnvironments } from '../../helpers/sandbox-realm';

/**
 * The developer API's realm (#715): `GET /developer/v1-rc.1/realm`.
 *
 * The realm the developer works in, as the developer portal shows it: its
 * name and issuer, its environment ceiling (ADR-008), whether it is a paired
 * sandbox (ADR-019 Decision 11) and the other realm of its pair, and the
 * effective environments whose clients the portal's flow test console runs
 * here (ADR-020 §3). The portal's server refuses a flow test of a client whose
 * effective environment, as the client's representation gives it, is not in
 * that list; the page shows the realm and the Sandbox/Live switch.
 *
 * Nothing here is secret: an issuer is published by its realm's discovery
 * document, and the other realm of a pair is named by its name and issuer
 * alone.
 */

const TAGS = ['Developer API'];

const environmentSchema = z.enum(ENVIRONMENTS);

/** The other realm of a pair: the sandbox of a live realm, or the live realm of a sandbox. */
const pairedRealmSchema = z.object({
  name: z.string().meta({ description: "The other realm's name." }),
  issuer: z
    .string()
    .nullable()
    .meta({ description: "The other realm's issuer; null while it has none." }),
});

export const developerRealmSchema = z
  .object({
    name: z.string().meta({ description: "The realm's name." }),
    issuer: z.string().meta({
      description: "The realm's issuer, the iss of every token it issues.",
    }),
    environmentCeiling: environmentSchema.meta({
      description:
        "The realm's environment ceiling (ADR-008): a client runs as the stricter of its own environment and this.",
    }),
    sandbox: z.boolean().meta({
      description:
        'Whether the realm is the paired sandbox of a live realm (ADR-019 Decision 11): its tokens name its own issuer, so no resource server of the live realm accepts them.',
    }),
    pairedRealm: pairedRealmSchema.nullable().meta({
      description:
        "The other realm of the realm's pair: its sandbox when it is a live realm that has one, its live realm when it is a sandbox; null when it has no pair.",
    }),
    flowTestEnvironments: z.array(environmentSchema).meta({
      description:
        "The effective environments whose clients the developer portal's flow test console runs in this realm: development and staging, and production too in a sandbox.",
    }),
  })
  .meta({ id: 'DeveloperRealm' });

export type DeveloperRealm = z.infer<typeof developerRealmSchema>;

export function registerDeveloperRealmRoutes(fastify: FastifyInstance): void {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const read = familyOperation(
    'developer',
    { operationClass: 'read', permission: 'realm.read' },
    { subjects: ['user'] }
  );

  typed.get(
    '/realm',
    {
      preValidation: read.guard,
      schema: {
        operationId: 'developer.realm.get',
        description:
          "Read the realm the token's developer works in: its name, issuer and environment ceiling, whether it is a paired sandbox and the other realm of its pair, and the effective environments whose clients the developer portal's flow test console runs here.",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...read.schema,
        'x-qauth-errors': [401, 403],
        response: { 200: developerRealmSchema },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      const resolved = requestRealm(request);
      const realms = fastify.repositories.realms;
      // The resolver's row may be up to its cache time old: the ceiling is
      // read from the row as it stands. The pairing never changes.
      const realm = (await realms.findById(resolved.id)) ?? resolved;
      const paired =
        realm.sandboxOfRealmId === null
          ? await realms.findSandboxOf(realm.id)
          : await realms.findById(realm.sandboxOfRealmId);
      reply.header('Cache-Control', 'no-store');
      const body: DeveloperRealm = {
        name: realm.name,
        issuer: realm.issuer ?? resolved.issuer ?? '',
        environmentCeiling: parseEnvironment(realm.maxEnvironmentLaxity),
        sandbox: realm.sandboxOfRealmId !== null,
        pairedRealm:
          paired === undefined
            ? null
            : { name: paired.name, issuer: paired.issuer },
        flowTestEnvironments: [...flowTestEnvironments(realm)],
      };
      return reply.send(body);
    }
  );
}
