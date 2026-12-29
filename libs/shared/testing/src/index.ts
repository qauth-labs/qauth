// Fastify test helpers
export * from './lib/fastify-test-helpers';
// Supertest helpers
export * from './lib/supertest-helpers';
// Test fixtures
export * from './lib/fixtures';
// A clock that moves only when a test moves it (job runner, delivery role)
export * from './lib/manual-clock';
// Generated-migration runner shared by every container-backed suite (#167/#240)
export * from './lib/drizzle-migrations';
// The images docker-compose.yml runs, which the two harnesses below start
export * from './lib/compose-image';
// Postgres testcontainer harness (repository integration tests)
export * from './lib/pg-testcontainer';
// Redis testcontainer harness (wallet-flow / session integration tests, #240)
export * from './lib/redis-testcontainer';
