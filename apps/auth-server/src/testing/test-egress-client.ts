/**
 * The test egress client, for a suite whose server tells one egress refusal
 * from another. A boot of the e2e harness resets the module registry, so a
 * client imported at the top of a test throws an `EgressError` of another
 * class than the one the app checks for, and its refusal is a 500. Import this
 * module in the boot's `adminListener`, which runs after the reset: it then
 * gives the client of the module the app loaded.
 */
export { createTestEgressClient } from '@qauth-labs/fastify-plugin-egress';
