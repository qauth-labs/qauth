import type { FastifyPluginAsync } from 'fastify';

import { adminAccountRoutes } from './admins-routes';
import { adminRoleRoutes } from './roles-routes';
import { serviceAccountRoutes } from './service-accounts-routes';

/**
 * The administration of admins (ADR-019 Decision 7, issue #1320): admin
 * accounts and their grants, custom admin roles and service accounts. Each
 * route is registered when the pipeline's registry holds its operation: a
 * test registry built from fixture operations alone serves none of them.
 */
export const administrationRoutes: FastifyPluginAsync = async (fastify) => {
  adminAccountRoutes(fastify);
  adminRoleRoutes(fastify);
  serviceAccountRoutes(fastify);
};
