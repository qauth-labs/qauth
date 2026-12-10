/**
 * The gallery's registry: one entry per page (`/<id>`), each naming the exports of `libs/ui` it
 * shows and rendering every state they have. `registry.test.tsx` checks that the registry lists
 * every export of both entry points, and nothing else.
 */
import { type ReactNode, useId, useState } from 'react';

import {
  Alert,
  applyBrand,
  AppShell,
  type AppShellLayout,
  BRAND_FONTS,
  BrandError,
  Button,
  buttonVariants,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  COLOR_TOKENS,
  contrastFailures,
  contrastRatio,
  CopyField,
  ErrorPage,
  FormField,
  Heading,
  Input,
  Label,
  Link,
  oklchToRgb,
  PageShell,
  parseHex,
  STATIC_TOKENS,
  Text,
  VisuallyHidden,
} from '../../src/index';
import { Checkbox, Dialog, SecretReveal, Select, Switch } from '../../src/interactive/index';

/** The entry point an export comes from. */
export type EntryPoint = 'static' | 'interactive';

/**
 * One state of a page. The names the design system documents are `default`, `focus`, `disabled`,
 * `invalid` and `loading`; a component without one of them says so in its entry's `notes`.
 */
export interface GalleryState {
  name: string;
  render: () => ReactNode;
  /**
   * For a component that opens in a portal on `<body>` (a dialog): the component open. Its cell
   * holds a trigger, as a portal cannot open inside a panel, and `/<id>/<state>` shows it open,
   * in the page's theme (`?theme=light` or `?theme=dark`), with no click.
   */
  overlay?: (close: () => void) => ReactNode;
}

export interface GalleryEntry {
  /** The page's path, `/<id>`: kebab-case, unique. */
  id: string;
  title: string;
  entry: EntryPoint;
  /** The entry point's exports this page shows (runtime exports; types have no page). */
  exports: readonly string[];
  /** Which documented states the component does not have, and why. */
  notes?: string;
  states: readonly GalleryState[];
}

/** The focus state cannot be the browser's own in two panels at once; see gallery.css. */
const FOCUS_NOTE = 'The focus cells draw the focus ring from the gallery stylesheet.';

function Row({ children }: { children: ReactNode }) {
  return <div className="flex flex-wrap items-center gap-3">{children}</div>;
}

function InputSample(props: React.InputHTMLAttributes<HTMLInputElement>) {
  const id = useId();
  return (
    <div className="flex max-w-sm flex-col gap-1.5">
      <Label htmlFor={id}>Email</Label>
      <Input id={id} type="email" placeholder="you@example.com" {...props} />
    </div>
  );
}

function FormFieldSample({ error }: { error?: string }) {
  const id = useId();
  return (
    <div className="max-w-sm">
      <FormField
        label="Email"
        htmlFor={id}
        error={error}
        helperText="We send the sign-in code here."
      >
        <Input
          id={id}
          type="email"
          defaultValue="ada@example"
          aria-invalid={error ? 'true' : undefined}
        />
      </FormField>
    </div>
  );
}

/**
 * A console page in a shell: the account console's sections (phone first) or the admin
 * console's (desktop first), or a signed-out page with no navigation. Each shell has its own
 * content id, as two panels show it.
 */
function AppShellSample({
  layout,
  signedOut = false,
}: {
  layout: AppShellLayout;
  signedOut?: boolean;
}) {
  const id = useId();
  const sections =
    layout === 'phone-first'
      ? ['Overview', 'Security', 'Sessions', 'Authorized apps']
      : ['Realms', 'Clients', 'Users', 'Events'];
  return (
    // The shell is a page's outermost box; here a bordered box stands for the browser's window.
    <div className="border-border overflow-hidden border">
      <AppShell
        className="min-h-0"
        layout={layout}
        mainId={`app-shell-${id}`}
        header={
          <Text as="span" className="font-semibold">
            {layout === 'phone-first' ? 'Account' : 'Admin console'}
          </Text>
        }
        headerActions={
          signedOut ? undefined : (
            <Button type="button" variant="ghost" size="sm">
              Sign out
            </Button>
          )
        }
        navigation={
          signedOut ? undefined : (
            <ul>
              {sections.map((section, index) => (
                <li key={section}>
                  <a href="#app-shell" aria-current={index === 1 ? 'page' : undefined}>
                    {section}
                  </a>
                </li>
              ))}
            </ul>
          )
        }
        footer={<Link href="#app-shell">Terms</Link>}
      >
        <Heading level={1}>{signedOut ? 'You are signed out' : sections[1]}</Heading>
        <Text>
          {signedOut
            ? 'No navigation and no header actions: only the content.'
            : layout === 'phone-first'
              ? 'One column, the width of a phone first.'
              : 'The navigation beside the content on a wide screen, above it on a phone.'}
        </Text>
      </AppShell>
    </div>
  );
}

const LANGUAGES = [
  { value: 'en', label: 'English' },
  { value: 'ja', label: '日本語' },
  { value: 'tr', label: 'Türkçe' },
  { value: 'de', label: 'Deutsch', disabled: true },
];

/** A trigger that opens an overlay; the overlay follows the page's theme (`?theme=`). */
function OpenOnClick({
  label,
  children,
}: {
  label: string;
  children: (close: () => void) => ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button type="button" variant="outline" onClick={() => setOpen(true)}>
        {label}
      </Button>
      {open ? children(() => setOpen(false)) : null}
    </>
  );
}

/** The path segment of a state's own page: its name in kebab-case. */
export function stateSlug(state: GalleryState): string {
  return state.name.replaceAll(' ', '-');
}

/** A state shown by an overlay: its cell holds the trigger; its own page shows it open. */
function overlayState(
  name: string,
  label: string,
  overlay: (close: () => void) => ReactNode
): GalleryState {
  return { name, overlay, render: () => <OpenOnClick label={label}>{overlay}</OpenOnClick> };
}

function TokenSwatches() {
  return (
    <ul className="grid grid-cols-1 gap-2 sm:grid-cols-2">
      {COLOR_TOKENS.map((token) => (
        <li key={token.path} className="flex items-center gap-2 text-xs">
          <span
            aria-hidden="true"
            className="border-border size-6 shrink-0 border"
            style={{ backgroundColor: `var(${token.cssVar})` }}
          />
          <code>{token.cssVar}</code>
        </li>
      ))}
    </ul>
  );
}

function ContrastTable() {
  const byPath = new Map(COLOR_TOKENS.map((token) => [token.path, token]));
  const rows = COLOR_TOKENS.flatMap((fg) =>
    fg.contrast.flatMap((rule) =>
      rule.on.map((bgPath) => {
        const bg = byPath.get(bgPath);
        const ratio = (mode: 'light' | 'dark') =>
          bg ? contrastRatio(oklchToRgb(fg[mode]), oklchToRgb(bg[mode])).toFixed(2) : '?';
        return { key: `${fg.path} ${bgPath}`, fg, bgPath, min: rule.min, ratio };
      })
    )
  );
  const failures = contrastFailures(COLOR_TOKENS);
  return (
    <div className="flex flex-col gap-2 text-xs">
      <Text size="sm">
        {failures.length === 0
          ? `Every contrast floor holds in light and dark (${rows.length} pairs).`
          : `${failures.length} pairs fall short.`}
      </Text>
      {/* Fixed columns, and the token names break, so the table fits a 320 px phone. */}
      <table className="w-full table-fixed border-collapse text-left">
        <colgroup>
          <col className="w-[32%]" />
          <col className="w-[32%]" />
          <col className="w-[12%]" />
          <col className="w-[12%]" />
          <col className="w-[12%]" />
        </colgroup>
        <thead>
          <tr>
            <th className="py-1 pr-2">Text</th>
            <th className="py-1 pr-2">On</th>
            <th className="py-1 pr-2">Floor</th>
            <th className="py-1 pr-2">Light</th>
            <th className="py-1">Dark</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.key} className="border-border border-t">
              <td className="py-1 pr-2 font-mono break-all">{row.fg.cssVar}</td>
              <td className="py-1 pr-2 font-mono break-all">{row.bgPath}</td>
              <td className="py-1 pr-2">{row.min}</td>
              <td className="py-1 pr-2">{row.ratio('light')}</td>
              <td className="py-1">{row.ratio('dark')}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function BrandSample() {
  let refused: readonly string[] = [];
  try {
    applyBrand({ primary: 'red', font: 'comic' });
  } catch (error) {
    if (error instanceof BrandError) refused = error.issues;
  }
  const css = applyBrand({ primary: '#1d4ed8', darkMode: false });
  return (
    <div className="flex flex-col gap-3 text-sm">
      <Text size="sm">
        Fonts: <code>{Object.keys(BRAND_FONTS).join(', ')}</code>. <code>parseHex</code> reads{' '}
        <code>#1d4ed8</code> as <code>{JSON.stringify(parseHex('#1d4ed8'))}</code>.
      </Text>
      <Text size="sm">A refused brand lists every problem at once:</Text>
      <ul className="list-disc pl-5">
        {refused.map((issue) => (
          <li key={issue}>{issue}</li>
        ))}
      </ul>
      <Text size="sm">
        The first lines of{' '}
        <code>applyBrand(&#123; primary: &apos;#1d4ed8&apos;, darkMode: false &#125;)</code>:
      </Text>
      <pre className="bg-muted p-3 text-xs break-all whitespace-pre-wrap">
        {css.split('\n').slice(0, 12).join('\n')}
      </pre>
    </div>
  );
}

export const REGISTRY: readonly GalleryEntry[] = [
  // The static entry: @qauth-labs/ui.
  {
    id: 'alert',
    title: 'Alert',
    entry: 'static',
    exports: ['Alert'],
    notes: 'An alert is not focusable and has no disabled, invalid or loading state.',
    states: (['info', 'success', 'warning', 'error'] as const).map((variant) => ({
      name: variant,
      render: () => (
        <Alert variant={variant} title={`${variant[0].toUpperCase()}${variant.slice(1)}`}>
          <p>The message says what happened and what to do.</p>
        </Alert>
      ),
    })),
  },
  {
    id: 'app-shell',
    title: 'AppShell',
    entry: 'static',
    exports: ['AppShell'],
    notes:
      'The page around a console: it has no focus, disabled, invalid or loading state. Tab from a panel’s top reaches its skip link, which shows while it has focus.',
    states: [
      { name: 'phone-first', render: () => <AppShellSample layout="phone-first" /> },
      { name: 'desktop-first', render: () => <AppShellSample layout="desktop-first" /> },
      {
        name: 'signed-out',
        render: () => <AppShellSample layout="desktop-first" signedOut />,
      },
    ],
  },
  {
    id: 'button',
    title: 'Button',
    entry: 'static',
    exports: ['Button', 'buttonVariants'],
    notes: `A button has no invalid state. ${FOCUS_NOTE}`,
    states: [
      {
        name: 'default',
        render: () => (
          <Row>
            <Button>Default</Button>
            <Button variant="secondary">Secondary</Button>
            <Button variant="outline">Outline</Button>
            <Button variant="ghost">Ghost</Button>
            <Button variant="destructive">Destructive</Button>
            <Button variant="link">Link</Button>
          </Row>
        ),
      },
      {
        name: 'sizes',
        render: () => (
          <Row>
            <Button size="sm">Small</Button>
            <Button>Default</Button>
            <Button size="lg">Large</Button>
            <a href="#button" className={buttonVariants({ variant: 'outline' })}>
              A link styled as a button
            </a>
          </Row>
        ),
      },
      {
        name: 'focus',
        render: () => (
          <Row>
            <Button>Default</Button>
            <Button variant="outline">Outline</Button>
          </Row>
        ),
      },
      {
        name: 'disabled',
        render: () => (
          <Row>
            <Button disabled>Default</Button>
            <Button variant="outline" disabled>
              Outline
            </Button>
          </Row>
        ),
      },
      {
        name: 'loading',
        render: () => (
          <Row>
            <Button loading>Saving</Button>
            <Button variant="outline" loading>
              Loading
            </Button>
          </Row>
        ),
      },
    ],
  },
  {
    id: 'card',
    title: 'Card',
    entry: 'static',
    exports: ['Card', 'CardContent', 'CardDescription', 'CardHeader', 'CardTitle'],
    notes: 'A card is a surface: it has no focus, disabled, invalid or loading state.',
    states: [
      {
        name: 'default',
        render: () => (
          <Card className="max-w-sm">
            <CardHeader>
              <CardTitle>Register an application</CardTitle>
              <CardDescription>Create OAuth client credentials.</CardDescription>
            </CardHeader>
            <CardContent>
              <Text size="sm">The card&apos;s content.</Text>
            </CardContent>
          </Card>
        ),
      },
    ],
  },
  {
    id: 'copy-field',
    title: 'CopyField',
    entry: 'static',
    exports: ['CopyField'],
    notes: `A copy field has no disabled, invalid or loading state. ${FOCUS_NOTE}`,
    states: [
      { name: 'default', render: () => <CopyField label="Client ID" value="app-7d1f0c" /> },
      {
        name: 'focus',
        render: () => <CopyField label="Client secret" value="qs_9b2e4c1d7a" />,
      },
    ],
  },
  {
    id: 'error-page',
    title: 'ErrorPage',
    entry: 'static',
    exports: ['ErrorPage'],
    notes: 'An error page renders text only: it has no focus, disabled, invalid or loading state.',
    states: [
      {
        name: 'default',
        render: () => (
          <ErrorPage
            title="This link has expired"
            description="Sign-in links work for 10 minutes."
            action="Go back to the app and sign in again."
            traceId="4bf92f3577b34da6a3ce929d0e0e4736"
          />
        ),
      },
      {
        name: 'with detail',
        render: () => (
          <ErrorPage
            title="Something went wrong"
            description="The server could not finish the request."
            action="Try again in a minute. If it keeps happening, send the trace id to support."
            detail="<script>shown as text</script>"
            traceId="00f067aa0ba902b7"
          />
        ),
      },
    ],
  },
  {
    id: 'form-field',
    title: 'FormField',
    entry: 'static',
    exports: ['FormField'],
    notes: 'Focus and disabled belong to the control inside it; see Input.',
    states: [
      { name: 'default', render: () => <FormFieldSample /> },
      { name: 'invalid', render: () => <FormFieldSample error="Enter a full email address." /> },
    ],
  },
  {
    id: 'heading',
    title: 'Heading',
    entry: 'static',
    exports: ['Heading'],
    notes: 'A heading has no focus, disabled, invalid or loading state.',
    states: [
      {
        name: 'default',
        render: () => (
          <div className="flex flex-col gap-2">
            {([1, 2, 3, 4, 5, 6] as const).map((level) => (
              <Heading key={level} level={level}>
                Heading level {level}
              </Heading>
            ))}
          </div>
        ),
      },
    ],
  },
  {
    id: 'input',
    title: 'Input',
    entry: 'static',
    exports: ['Input'],
    notes: `An input has no loading state. ${FOCUS_NOTE}`,
    states: [
      { name: 'default', render: () => <InputSample /> },
      { name: 'focus', render: () => <InputSample defaultValue="ada@example.com" /> },
      { name: 'disabled', render: () => <InputSample disabled /> },
      { name: 'invalid', render: () => <InputSample aria-invalid="true" defaultValue="ada@" /> },
    ],
  },
  {
    id: 'label',
    title: 'Label',
    entry: 'static',
    exports: ['Label'],
    notes: 'A label takes its state from its control; see Input.',
    states: [{ name: 'default', render: () => <Label>Email address</Label> }],
  },
  {
    id: 'link',
    title: 'Link',
    entry: 'static',
    exports: ['Link'],
    notes: `A link has no disabled, invalid or loading state. ${FOCUS_NOTE}`,
    states: [
      {
        name: 'default',
        render: () => (
          <Text size="sm">
            Read the <Link href="#link">terms of use</Link> before you continue.
          </Text>
        ),
      },
      { name: 'focus', render: () => <Link href="#link">Forgot your password?</Link> },
    ],
  },
  {
    id: 'page-shell',
    title: 'PageShell',
    entry: 'static',
    exports: ['PageShell'],
    notes: 'The page around a screen: it has no focus, disabled, invalid or loading state.',
    states: [
      {
        name: 'default',
        render: () => (
          <div className="border-border border">
            <PageShell
              className="min-h-0"
              header={<Text className="font-semibold">Example realm</Text>}
              footer={<Link href="#page-shell">Terms</Link>}
            >
              <Heading level={1}>Sign in</Heading>
              <Text>One column, the width of a phone first.</Text>
            </PageShell>
          </div>
        ),
      },
    ],
  },
  {
    id: 'text',
    title: 'Text',
    entry: 'static',
    exports: ['Text'],
    notes: 'Text has no focus, disabled, invalid or loading state.',
    states: [
      {
        name: 'default',
        render: () => (
          <div className="flex flex-col gap-2">
            <Text>Body text in the default tone.</Text>
            <Text tone="muted">Muted text, for what is secondary.</Text>
            <Text size="sm">Small body text.</Text>
            <Text as="span" tone="muted" size="sm">
              A small muted span.
            </Text>
          </div>
        ),
      },
    ],
  },
  {
    id: 'visually-hidden',
    title: 'VisuallyHidden',
    entry: 'static',
    exports: ['VisuallyHidden'],
    notes: 'Hidden text has no state; the button beside it is named by it.',
    states: [
      {
        name: 'default',
        render: () => (
          <Button variant="outline" size="sm">
            <span aria-hidden="true">×</span>
            <VisuallyHidden>Close the notice</VisuallyHidden>
          </Button>
        ),
      },
    ],
  },
  {
    id: 'tokens',
    title: 'Tokens and contrast',
    entry: 'static',
    exports: [
      'COLOR_TOKENS',
      'STATIC_TOKENS',
      'contrastFailures',
      'contrastRatio',
      'oklchToRgb',
      'parseHex',
    ],
    notes: 'Data, not a component: each panel shows its mode.',
    states: [
      { name: 'colours', render: () => <TokenSwatches /> },
      { name: 'contrast', render: () => <ContrastTable /> },
      {
        name: 'static tokens',
        render: () => (
          <ul className="flex flex-col gap-1 text-xs">
            {STATIC_TOKENS.map((token) => (
              <li key={token.path}>
                <code>{token.cssVar}</code>: <code>{token.css}</code>
              </li>
            ))}
          </ul>
        ),
      },
    ],
  },
  {
    id: 'brand',
    title: 'Brand settings',
    entry: 'static',
    exports: ['applyBrand', 'BrandError', 'BRAND_FONTS'],
    notes: 'A function, not a component: the page shows what it returns and what it refuses.',
    states: [{ name: 'default', render: () => <BrandSample /> }],
  },

  // The interactive entry: @qauth-labs/ui/interactive.
  {
    id: 'checkbox',
    title: 'Checkbox',
    entry: 'interactive',
    exports: ['Checkbox'],
    notes: `A checkbox has no loading state. ${FOCUS_NOTE}`,
    states: [
      {
        name: 'default',
        render: () => (
          <div className="flex flex-col gap-3">
            <Checkbox name="remember">Remember this device</Checkbox>
            <Checkbox name="news" defaultChecked description="Once a month at most.">
              Send me product news
            </Checkbox>
          </div>
        ),
      },
      { name: 'focus', render: () => <Checkbox defaultChecked>Remember this device</Checkbox> },
      {
        name: 'disabled',
        render: () => (
          <div className="flex flex-col gap-3">
            <Checkbox disabled>Remember this device</Checkbox>
            <Checkbox disabled defaultChecked>
              Send me product news
            </Checkbox>
          </div>
        ),
      },
      {
        name: 'invalid',
        render: () => (
          <Checkbox required error="Accept the terms to continue.">
            I accept the terms of use
          </Checkbox>
        ),
      },
    ],
  },
  {
    id: 'switch',
    title: 'Switch',
    entry: 'interactive',
    exports: ['Switch'],
    notes: `A switch has no loading state. ${FOCUS_NOTE}`,
    states: [
      {
        name: 'default',
        render: () => (
          <div className="flex flex-col gap-3">
            <Switch>Email me at each sign-in</Switch>
            <Switch defaultChecked description="It applies at once.">
              Dark mode on the sign-in pages
            </Switch>
          </div>
        ),
      },
      { name: 'focus', render: () => <Switch defaultChecked>Email me at each sign-in</Switch> },
      {
        name: 'disabled',
        render: () => (
          <div className="flex flex-col gap-3">
            <Switch disabled>Email me at each sign-in</Switch>
            <Switch disabled defaultChecked>
              Dark mode on the sign-in pages
            </Switch>
          </div>
        ),
      },
      {
        name: 'invalid',
        render: () => <Switch error="Your realm requires this setting.">Require a passkey</Switch>,
      },
    ],
  },
  {
    id: 'select',
    title: 'Select',
    entry: 'interactive',
    exports: ['Select'],
    notes: `A select has no loading state. Its list opens in a portal, which follows the page's theme (?theme=dark). ${FOCUS_NOTE}`,
    states: [
      {
        name: 'default',
        render: () => (
          <div className="flex max-w-sm flex-col gap-4">
            <Select label="Language" options={LANGUAGES} placeholder="Choose a language" />
            <Select
              label="Language"
              options={LANGUAGES}
              defaultValue="ja"
              description="The language of the sign-in pages."
            />
          </div>
        ),
      },
      {
        name: 'focus',
        render: () => (
          <div className="max-w-sm">
            <Select label="Language" options={LANGUAGES} defaultValue="en" />
          </div>
        ),
      },
      {
        name: 'disabled',
        render: () => (
          <div className="max-w-sm">
            <Select label="Language" options={LANGUAGES} defaultValue="en" disabled />
          </div>
        ),
      },
      {
        name: 'invalid',
        render: () => (
          <div className="max-w-sm">
            <Select label="Language" options={LANGUAGES} error="Choose a language." />
          </div>
        ),
      },
    ],
  },
  {
    id: 'dialog',
    title: 'Dialog',
    entry: 'interactive',
    exports: ['Dialog'],
    notes:
      'Each state has a page of its own that shows it open, in light or dark (the links under it). Focus, disabled, invalid and loading belong to the controls inside it.',
    states: [
      overlayState('dialog', 'Open a dialog', (close) => (
        <Dialog
          title="Edit the client"
          onClose={close}
          footer={
            <>
              <Button variant="outline" onClick={close}>
                Cancel
              </Button>
              <Button onClick={close}>Save</Button>
            </>
          }
        >
          <p>Escape or a click on the backdrop closes it.</p>
        </Dialog>
      )),
      overlayState('alertdialog', 'Open an alert dialog', (close) => (
        <Dialog
          variant="alertdialog"
          title="Delete this client?"
          onClose={close}
          footer={
            <>
              <Button variant="outline" onClick={close}>
                Cancel
              </Button>
              <Button variant="destructive" onClick={close}>
                Delete client
              </Button>
            </>
          }
        >
          <p>This cannot be undone. Escape cancels; the backdrop does nothing.</p>
        </Dialog>
      )),
      overlayState('not dismissible', 'Open, busy', (close) => (
        <Dialog
          title="Deleting the client"
          dismissible={false}
          onClose={close}
          footer={
            <Button loading onClick={close}>
              Deleting
            </Button>
          }
        >
          <p>Neither Escape nor the backdrop closes it while the action runs.</p>
          <Button variant="outline" onClick={close}>
            Close the example
          </Button>
        </Dialog>
      )),
    ],
  },
  {
    id: 'secret-reveal',
    title: 'SecretReveal',
    entry: 'interactive',
    exports: ['SecretReveal'],
    notes:
      'Each state has a page of its own that shows it open, in light or dark (the links under it).',
    states: [
      overlayState('with a secret', 'Show a new secret', (close) => (
        <SecretReveal
          title="Client created"
          clientId="app-7d1f0c"
          clientSecret="qs_9b2e4c1d7a5f3e8b0c6d2a4f1e7b9c3d"
          onDone={close}
        />
      )),
      overlayState('public client', 'Show a public client', (close) => (
        <SecretReveal title="Client created" clientId="app-7d1f0c" onDone={close} />
      )),
    ],
  },
];
