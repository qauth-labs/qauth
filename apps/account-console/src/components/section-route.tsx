import { useSearch } from '@tanstack/react-router';

import { useTraceId } from '../routes/__root';
import { headTranslator, pageTitle, sectionName } from './console-shell';
import { type SectionId, SectionPage } from './section';

/**
 * WHAT EVERY SECTION'S ROUTE SHARES (#684): its page title, its page in the
 * section's state, and the loading and error states it renders inside the
 * shell (`pendingComponent`, `errorComponent`).
 *
 * The browser checks of apps/ui-checks open each state by its address. A
 * section shows its loading and error states only while it loads or after a
 * failure, which no address gives; so the checks' build, `vite build --mode
 * checks` (the command in apps/ui-checks/pages.json), lets `?state=loading`
 * and `?state=error` show them on any section's page. Every other build reads
 * `import.meta.env.MODE` as another constant, and drops the code.
 */
export const STATE_PREVIEW: boolean = import.meta.env.MODE === 'checks';

/** A state the checks' build shows by `?state=`. */
type PreviewState = 'loading' | 'error';

/** A section route's search: `state` in the checks' build alone, nothing in any other. */
export function previewSearch(search: Record<string, unknown>): { state?: PreviewState } {
  if (!STATE_PREVIEW) return {};
  const state = search['state'];
  return state === 'loading' || state === 'error' ? { state } : {};
}

/** A section route's `head`: the section's name, then the console's. */
export function sectionHead(section: SectionId) {
  return ({ matches }: { matches: readonly { routeId: string; loaderData?: unknown }[] }) => {
    const translator = headTranslator(matches);
    return { meta: [{ title: pageTitle(translator, sectionName(translator.t, section)) }] };
  };
}

/** A section's page as its route shows it: empty, until the section is built. */
export function SectionRoutePage({ section }: { readonly section: SectionId }) {
  const traceId = useTraceId();
  const search = useSearch({ strict: false }) as { readonly state?: PreviewState };
  const state = STATE_PREVIEW && search.state !== undefined ? search.state : 'empty';
  return <SectionPage section={section} state={state} traceId={traceId} />;
}

/** A section's loading state, while its route loads. */
export function SectionPending({ section }: { readonly section: SectionId }) {
  return <SectionPage section={section} state="loading" traceId={useTraceId()} />;
}

/** A section's error state, when its route failed: the cause stays on the server (`router.tsx`). */
export function SectionFailed({ section }: { readonly section: SectionId }) {
  return <SectionPage section={section} state="error" traceId={useTraceId()} />;
}
