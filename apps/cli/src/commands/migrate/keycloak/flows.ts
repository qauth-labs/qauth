import type { KeycloakRealm } from './export-model';

/**
 * The flows Keycloak gives every realm (#1872), by the member of the realm
 * that names the one in use.
 */
export const BUILT_IN_FLOWS = Object.freeze({
  browserFlow: 'browser',
  registrationFlow: 'registration',
  directGrantFlow: 'direct grant',
  resetCredentialsFlow: 'reset credentials',
  clientAuthenticationFlow: 'clients',
  dockerAuthenticationFlow: 'docker auth',
  firstBrokerLoginFlow: 'first broker login',
} as const);

/** A member of the realm that names a flow. */
export type FlowMember = keyof typeof BUILT_IN_FLOWS;

/**
 * Whether the flow `alias` is the built-in one for `member`. A realm can be
 * made with a flow of its own under that name, which the export then marks as
 * not built in.
 */
export const isBuiltInFlow = (
  realm: KeycloakRealm,
  member: FlowMember,
  alias: string
): boolean =>
  alias === BUILT_IN_FLOWS[member] &&
  !(realm.authenticationFlows ?? []).some(
    (flow) => flow.alias === alias && flow.builtIn === false
  );
