/**
 * The bounds of an agent's stored avatar (#1654), for the upload check of the
 * account API in the auth server, which may not import the database library
 * itself.
 */
export {
  AGENT_AVATAR_MAX_DIMENSION,
  AGENT_AVATAR_MAX_STORED_BYTES,
} from '@qauth-labs/infra-db';
