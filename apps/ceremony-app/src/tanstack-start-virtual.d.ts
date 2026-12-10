// Start's resolved server entry: src/server.tsx. Aliased by the Start Vite
// plugin; imported by src/node-entry.ts.
declare module 'virtual:tanstack-start-server-entry' {
  import type { ServerEntry } from '@tanstack/react-start/server-entry';

  const entry: ServerEntry;
  export default entry;
}
