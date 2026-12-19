import { portalAuth } from '../portal-auth';

/** The realm's issuer for the add-app wizard's snippets (#603). */
export interface PortalIssuer {
  /** As the portal's settings name it, and its discovery document does; `null` with no sign-in. */
  readonly issuer: string | null;
}

/**
 * The issuer of the realm the portal signs developers in to, whose clients they make: the
 * snippets of the add-app wizard's last step name it. Public, as discovery publishes it.
 */
export async function portalIssuerHandler(): Promise<PortalIssuer> {
  return { issuer: portalAuth()?.settings.issuer ?? null };
}
