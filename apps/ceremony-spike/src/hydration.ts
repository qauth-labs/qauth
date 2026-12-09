import { createIsomorphicFn } from '@tanstack/react-start';

/**
 * Whether this server's pages hydrate: TanStack Start's `<Scripts />` in the
 * document, the framework's default (`SPIKE_HYDRATION=on`), or a server-only
 * render with no framework script at all (any other value). One build serves
 * every set-up, so the spike compares them on the same pages. On the client
 * the answer is always yes: the client code runs only on a page that hydrates.
 * `SPIKE_HYDRATION=transform` renders no `<Scripts />` but keeps Start's own
 * render handler (`server.tsx`), to show what that handler writes by itself.
 */
export const hydrates = createIsomorphicFn()
  .server(() => process.env['SPIKE_HYDRATION'] === 'on')
  .client(() => true);
