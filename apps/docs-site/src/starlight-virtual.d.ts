/**
 * Modules Starlight's Vite plugin makes at build time. The site imports
 * Starlight's `StarlightPage`, a component shipped as source, so `tsc` checks
 * the components under it as well, and those import modules for which Starlight
 * publishes no types.
 */
declare module 'virtual:starlight/*';
