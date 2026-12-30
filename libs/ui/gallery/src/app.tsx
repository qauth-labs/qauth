import { Heading, Link, Text } from '../../src/index';
import {
  type GalleryEntry,
  type GalleryState,
  REGISTRY,
  stateSlug,
} from './registry';

const MODES = ['light', 'dark'] as const;

const ENTRY_POINTS = {
  static: '@qauth-labs/ui',
  interactive: '@qauth-labs/ui/interactive',
  'client-wizard': '@qauth-labs/ui/client-wizard',
} as const;

/**
 * The gallery: `/` lists the pages, `/<id>` shows one, every state in light and dark, and
 * `/<id>/<state>` shows an overlay state (a dialog) open.
 */
export function App({ path }: { path: string }) {
  const [id, slug] = path.replace(/^\/+|\/+$/g, '').split('/');
  const entry = REGISTRY.find((candidate) => candidate.id === id);
  if (!entry) return <Index />;
  const state = entry.states.find(
    (candidate) =>
      candidate.overlay !== undefined && stateSlug(candidate) === slug
  );
  return state ? (
    <OverlayPage entry={entry} state={state} />
  ) : (
    <EntryPage entry={entry} />
  );
}

/** One overlay state, open; `?theme=` sets its mode. Closing it goes back to the entry's page. */
function OverlayPage({
  entry,
  state,
}: {
  entry: GalleryEntry;
  state: GalleryState;
}) {
  return (
    <div className="bg-background text-foreground flex min-h-dvh flex-col gap-2 p-6">
      <Link href={`/${entry.id}`}>{entry.title}</Link>
      <Heading level={1}>
        {entry.title}: {state.name}
      </Heading>
      {state.overlay?.(() =>
        window.location.assign(`/${entry.id}${window.location.search}`)
      )}
    </div>
  );
}

function OverlayLinks({
  entry,
  state,
}: {
  entry: GalleryEntry;
  state: GalleryState;
}) {
  const path = `/${entry.id}/${stateSlug(state)}`;
  return (
    <Text as="span" tone="muted" size="sm">
      Open on its own page: <Link href={`${path}?theme=light`}>light</Link> ·{' '}
      <Link href={`${path}?theme=dark`}>dark</Link>
    </Text>
  );
}

function ThemeLinks({ path }: { path: string }) {
  return (
    <Text as="span" tone="muted" size="sm">
      Page theme (for dialogs and lists):{' '}
      <Link href={`${path}?theme=light`}>light</Link> ·{' '}
      <Link href={`${path}?theme=dark`}>dark</Link> ·{' '}
      <Link href={path}>system</Link>
    </Text>
  );
}

function Index() {
  return (
    <main className="bg-background text-foreground mx-auto flex min-h-dvh max-w-3xl flex-col gap-8 p-6">
      <header className="flex flex-col gap-2">
        <Heading level={1}>libs/ui gallery</Heading>
        <Text tone="muted">
          Every export of the design system, each in every state, in light and
          dark. A dev and test page: it is never built or shipped.
        </Text>
      </header>
      {(Object.keys(ENTRY_POINTS) as (keyof typeof ENTRY_POINTS)[]).map(
        (entryPoint) => (
          <section key={entryPoint} className="flex flex-col gap-3">
            <Heading level={2}>
              <code className="text-2xl">{ENTRY_POINTS[entryPoint]}</code>
            </Heading>
            <ul className="flex flex-col gap-2">
              {REGISTRY.filter((entry) => entry.entry === entryPoint).map(
                (entry) => (
                  <li key={entry.id}>
                    <Link href={`/${entry.id}`}>{entry.title}</Link>{' '}
                    <Text as="span" tone="muted" size="sm">
                      {entry.exports.join(', ')}
                    </Text>
                  </li>
                )
              )}
            </ul>
          </section>
        )
      )}
    </main>
  );
}

function EntryPage({ entry }: { entry: GalleryEntry }) {
  return (
    <div className="bg-background text-foreground flex min-h-dvh flex-col">
      <header className="border-border flex flex-col gap-2 border-b p-6">
        <Link href="/">All components</Link>
        <Heading level={1}>{entry.title}</Heading>
        <Text tone="muted" size="sm">
          From <code>{ENTRY_POINTS[entry.entry]}</code>:{' '}
          {entry.exports.join(', ')}.
        </Text>
        {entry.notes ? <Text size="sm">{entry.notes}</Text> : null}
        <ThemeLinks path={`/${entry.id}`} />
      </header>
      <div className="grid flex-1 lg:grid-cols-2">
        {MODES.map((mode) => (
          <section
            key={mode}
            data-theme={mode}
            aria-label={`${entry.title}, ${mode}`}
            className="bg-background text-foreground flex flex-col gap-8 p-6"
          >
            <Heading
              level={2}
              className="font-sans text-sm font-semibold tracking-wide uppercase"
            >
              {mode}
            </Heading>
            {entry.states.map((state) => (
              <div
                key={state.name}
                data-gallery-state={state.name}
                className="flex flex-col gap-3"
              >
                <Heading
                  level={3}
                  className="text-muted-foreground font-mono text-xs"
                >
                  {state.name}
                </Heading>
                <div>{state.render()}</div>
                {state.overlay ? (
                  <OverlayLinks entry={entry} state={state} />
                ) : null}
              </div>
            ))}
          </section>
        ))}
      </div>
    </div>
  );
}
