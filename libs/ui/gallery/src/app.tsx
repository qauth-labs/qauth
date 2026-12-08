import { Heading, Link, Text } from '../../src/index';
import { type GalleryEntry, REGISTRY } from './registry';

const MODES = ['light', 'dark'] as const;

const ENTRY_POINTS = {
  static: '@qauth-labs/ui',
  interactive: '@qauth-labs/ui/interactive',
} as const;

/** The gallery: `/` lists the pages, `/<id>` shows one, every state in light and dark. */
export function App({ path }: { path: string }) {
  const id = path.replace(/^\/+|\/+$/g, '');
  const entry = REGISTRY.find((candidate) => candidate.id === id);
  return entry ? <EntryPage entry={entry} /> : <Index />;
}

function ThemeLinks({ path }: { path: string }) {
  return (
    <Text as="span" tone="muted" size="sm">
      Page theme (for dialogs and lists): <Link href={`${path}?theme=light`}>light</Link> ·{' '}
      <Link href={`${path}?theme=dark`}>dark</Link> · <Link href={path}>system</Link>
    </Text>
  );
}

function Index() {
  return (
    <main className="bg-background text-foreground mx-auto flex min-h-dvh max-w-3xl flex-col gap-8 p-6">
      <header className="flex flex-col gap-2">
        <Heading level={1}>libs/ui gallery</Heading>
        <Text tone="muted">
          Every export of the design system, each in every state, in light and dark. A dev and test
          page: it is never built or shipped.
        </Text>
      </header>
      {(Object.keys(ENTRY_POINTS) as (keyof typeof ENTRY_POINTS)[]).map((entryPoint) => (
        <section key={entryPoint} className="flex flex-col gap-3">
          <Heading level={2}>
            <code className="text-2xl">{ENTRY_POINTS[entryPoint]}</code>
          </Heading>
          <ul className="flex flex-col gap-2">
            {REGISTRY.filter((entry) => entry.entry === entryPoint).map((entry) => (
              <li key={entry.id}>
                <Link href={`/${entry.id}`}>{entry.title}</Link>{' '}
                <Text as="span" tone="muted" size="sm">
                  {entry.exports.join(', ')}
                </Text>
              </li>
            ))}
          </ul>
        </section>
      ))}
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
          From <code>{ENTRY_POINTS[entry.entry]}</code>: {entry.exports.join(', ')}.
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
            <Heading level={2} className="font-sans text-sm font-semibold tracking-wide uppercase">
              {mode}
            </Heading>
            {entry.states.map((state) => (
              <div key={state.name} data-gallery-state={state.name} className="flex flex-col gap-3">
                <Heading level={3} className="text-muted-foreground font-mono text-xs">
                  {state.name}
                </Heading>
                <div>{state.render()}</div>
              </div>
            ))}
          </section>
        ))}
      </div>
    </div>
  );
}
