import adminPermissions from './lib/admin-permissions.json';
import type { AdminPermissionCatalogFile } from './lib/permissions';
import realmPolicySettings from './lib/realm-policy-settings.json';
import type { SecurityHeadersFile } from './lib/security-headers';
import securityHeaders from './lib/security-headers.json';
import type { RealmPolicySettingsFile } from './lib/settings';

export type * from './lib/permissions';
export type * from './lib/security-headers';
export type * from './lib/settings';

/**
 * The realm policy settings, as generated from the realm policy schema
 * (`@qauth-labs/server-realm-policy`, `pnpm nx test server-realm-policy -- -u`).
 */
export const REALM_POLICY_SETTINGS = realmPolicySettings as RealmPolicySettingsFile;

/**
 * The admin permission catalog and the built-in admin roles, as generated from
 * the auth server's registry (`pnpm nx test auth-server -- -u`, #679).
 */
export const ADMIN_PERMISSION_CATALOG = adminPermissions as AdminPermissionCatalogFile;

/**
 * The security headers the auth server sets on every answer, which the admin
 * console shows read-only (#695), as generated from the security-headers
 * plugin (`pnpm nx test auth-server -- -u`).
 */
export const SECURITY_HEADERS = securityHeaders as SecurityHeadersFile;
