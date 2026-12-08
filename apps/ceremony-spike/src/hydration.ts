import { createIsomorphicFn } from '@tanstack/react-start';

/**
 * Whether this server's pages hydrate: TanStack Start's `<Scripts />` in the
 * document, the framework's default (`SPIKE_HYDRATION=on`), or a server-only
 * render with no framework script at all (any other value). One build serves
 * both, so the spike compares them on the same pages. On the client the
 * answer is always yes: the client code runs only on a page that hydrates.
 */
export const hydrates = createIsomorphicFn()
  .server(() => process.env['SPIKE_HYDRATION'] === 'on')
  .client(() => true);
