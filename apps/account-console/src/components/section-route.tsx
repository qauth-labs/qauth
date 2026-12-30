import { useTraceId } from '../routes/__root';
import { headTranslator, pageTitle, sectionName } from './console-shell';
import { type SectionId, SectionPage } from './section';

/**
 * WHAT EVERY SECTION'S ROUTE SHARES (#684): its page title, and the loading
 * and error states it renders inside the shell (`pendingComponent`,
 * `errorComponent`).
 *
 * The browser checks of apps/ui-checks open each state by its address. A
 * section shows its loading and error states only while it loads or after a
 * failure, which no address gives; so the checks' build, `vite build --mode
 * checks` (the command in apps/ui-checks/pages.json), lets `?state=loading`
 * and `?state=error` show them on any section's page. Every other build reads
 * `import.meta.env.MODE` as another constant, and drops the code.
 */
export const STATE_PREVIEW: boolean = import.meta.env.MODE === 'checks';

/** A section route's `head`: the section's name, then the console's. */
export function sectionHead(section: SectionId) {
  return ({
    matches,
  }: {
    matches: readonly { routeId: string; loaderData?: unknown }[];
  }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, sectionName(translator.t, section)) },
      ],
    };
  };
}

/** A section's loading state, while its route loads. */
export function SectionPending({ section }: { readonly section: SectionId }) {
  return (
    <SectionPage section={section} state="loading" traceId={useTraceId()} />
  );
}

/** A section's error state, when its route failed: the cause stays on the server (`router.tsx`). */
export function SectionFailed({ section }: { readonly section: SectionId }) {
  return <SectionPage section={section} state="error" traceId={useTraceId()} />;
}
