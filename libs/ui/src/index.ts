/**
 * The static entry of `@qauth-labs/ui` (ADR-020 §6): the tokens and the components that render
 * native elements only. It imports no component library, so a page that never hydrates (the
 * ceremony app) gets controls that work without JavaScript. The React Aria components are in
 * `@qauth-labs/ui/interactive`.
 */
export * from './primitives';
export * from './tokens';
