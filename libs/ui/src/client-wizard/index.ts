/**
 * `@qauth-labs/ui/client-wizard`: the type-first add-app wizard (#603, ADR-020 §3, §5 criterion
 * 9) that the developer portal and the admin console both show. Its logic is plain data and
 * functions (`app-types`, `plan`), so a server test builds the same client payloads the pages do;
 * its components use native controls and the static entry's primitives, so the entry needs no
 * component library.
 */
export * from './add-app-wizard';
export * from './app-types';
export * from './plan';
