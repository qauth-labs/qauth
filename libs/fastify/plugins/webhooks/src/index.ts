// The webhook delivery route's wiring (issue #538), and the constants of
// `@qauth-labs/server-webhooks` for the app, which may not import a server
// library itself.
export * from './lib/fastify-plugin-webhooks';
export * from '@qauth-labs/server-webhooks';
