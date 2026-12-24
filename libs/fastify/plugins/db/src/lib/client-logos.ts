/**
 * The bounds of a client's stored logo (#1511), for the upload check of the
 * admin API in the auth server, which may not import the database library
 * itself.
 */
export {
  OAUTH_CLIENT_LOGO_MAX_DIMENSION,
  OAUTH_CLIENT_LOGO_MAX_STORED_BYTES,
} from '@qauth-labs/infra-db';
