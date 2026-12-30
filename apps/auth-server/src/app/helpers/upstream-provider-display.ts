import { UPSTREAM_OIDC_TYPE_PATTERN } from '@qauth-labs/fastify-plugin-federation';
import { DISPLAY_TEXT_PATTERN } from '@qauth-labs/shared-interaction-contract';

/**
 * What a sign-in page shows of an upstream identity provider (#639, #714):
 * its button's name and its place among the realm's. Read by the sign-in's
 * catalog (`upstream-providers.ts`) and by the admin API that sets them. A
 * leaf: it imports neither the environment nor the sign-in.
 */

/** The longest button name the `upstream` step carries. */
export const MAX_PROVIDER_NAME_LENGTH = 64;

/** A button name the `upstream` step can show: the contract's display text. */
const DISPLAY_TEXT = new RegExp(DISPLAY_TEXT_PATTERN, 'u');

/** A button name the step can carry, from what an operator or a plugin set. */
export function buttonName(name: string): string {
  return name.trim().slice(0, MAX_PROVIDER_NAME_LENGTH).trim();
}

/** Whether the step can show `name` as a button: one it cannot is left out of the list. */
export function showable(name: string): boolean {
  return name.length > 0 && DISPLAY_TEXT.test(name);
}

/** A provider's place among the realm's: what {@link compareUpstreamProviders} reads. */
export interface UpstreamProviderPlace {
  readonly type: string;
  readonly order: number;
}

/**
 * The order of a realm's providers, generic ones and plugins together: by
 * their display order, lowest first. Among equals the OpenID Connect ones
 * come first, each kind by type, so a realm that set no order lists them as
 * before plugins had one.
 */
export function compareUpstreamProviders(
  left: UpstreamProviderPlace,
  right: UpstreamProviderPlace
): number {
  const plugin = (type: string) =>
    UPSTREAM_OIDC_TYPE_PATTERN.test(type) ? 0 : 1;
  return (
    left.order - right.order ||
    plugin(left.type) - plugin(right.type) ||
    (left.type < right.type ? -1 : left.type > right.type ? 1 : 0)
  );
}
