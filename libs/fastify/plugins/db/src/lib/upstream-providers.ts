/**
 * The types of a realm's generic upstream OpenID Connect provider (#639), of
 * the mappers of its upstream providers (#713) and of their icons and links
 * (#714), for the sign-in flow and the admin API in the auth server, which
 * may not import the database library itself.
 */
export type {
  EndedUpstreamLink,
  NewRealmUpstreamProvider,
  NewUpstreamProviderIcon,
  RealmAuthMethodPluginDisplayChanges,
  RealmUpstreamProvider,
  RealmUpstreamProviderChanges,
  RealmUpstreamProviderSummary,
  UpstreamIconProvider,
  UpstreamMapperProvider,
  UpstreamProviderIconSummary,
  UpstreamProviderMapperRecord,
  UpstreamProviderMapperWriteResult,
} from '@qauth-labs/infra-db';
export {
  UPSTREAM_PROVIDER_ICON_MAX_DIMENSION,
  UPSTREAM_PROVIDER_ICON_MAX_STORED_BYTES,
} from '@qauth-labs/infra-db';
