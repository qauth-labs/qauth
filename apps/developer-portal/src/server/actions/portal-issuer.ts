import { createServerFn } from '@tanstack/react-start';

import { type PortalIssuer, portalIssuerHandler } from './portal-issuer.server';

export type { PortalIssuer };

export const portalIssuerFn = createServerFn({ method: 'GET' }).handler(
  portalIssuerHandler
);
