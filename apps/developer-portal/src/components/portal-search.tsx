import {
  CommandPalette,
  type CommandPaletteGroup,
} from '@qauth-labs/ui/interactive';
import { useRouter } from '@tanstack/react-router';

import { searchFn } from '../server/actions/search';
import { searchGroupsOf } from './search-groups';

/**
 * The search box of the signed-in header (#607, ADR-020 §5 criterion 3):
 * `@qauth-labs/ui`'s command palette over the developer's own clients, the
 * live sessions that signed in to them and the revoked tokens issued to them.
 * The palette's trigger is a link to `/search`, so the search works without
 * JavaScript, and a query that is a token is never sent: the palette offers
 * the token inspector instead.
 */
export function PortalSearch() {
  const router = useRouter();

  async function search(
    query: string,
    signal: AbortSignal
  ): Promise<CommandPaletteGroup[]> {
    const result = await searchFn({ data: { q: query }, signal });
    if (!result.ok) {
      if (result.error.code === 'UNAUTHENTICATED') {
        await router.navigate({ to: '/login' });
        return [];
      }
      // The palette announces a rejected search as a failed one.
      throw new Error('The search failed.');
    }
    return searchGroupsOf(result.data).map((group) => ({
      id: group.id,
      label: group.label,
      results: group.rows,
    }));
  }

  return (
    <CommandPalette
      search={search}
      onNavigate={(href) => void router.navigate({ href })}
      searchPageHref="/search"
      tokenInspectorHref="/token-inspector"
    />
  );
}
