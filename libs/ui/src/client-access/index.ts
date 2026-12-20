/**
 * `@qauth-labs/ui/client-access`: a client's secrets (#606, DEV-04) and its sessions and refresh
 * tokens (#625, DEV-05), the panels the developer portal and the admin console both show (#701,
 * ADR-020 §3). Each surface brings its data and its calls; the panels hold only their forms and
 * confirmations.
 */
export * from './secrets-panel';
export * from './sessions-panel';
export * from './types';
