// The credential service's wiring (#1716), and what the app works with of
// `@qauth-labs/server-credential-service`, which it may not import itself.
export * from './lib/fastify-plugin-credential-service';
export {
  type CredentialAnswer,
  type CredentialDecision,
  type CredentialRequest,
  type FindUpstreamIdentity,
  type LoadedCredentialAdapter,
  type UpstreamIdentity,
} from '@qauth-labs/server-credential-service';
