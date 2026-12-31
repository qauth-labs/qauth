# @qauth-labs/ui

QAuth's design system for its own front-ends: the developer portal now, the ceremony app, the
account console and the admin console next (ADR-020).

## Overview

`@qauth-labs/ui` is QAuth's design system: the design tokens, the theme stylesheets built from
them, and the React primitives styled with them.

- **Tokens** — `src/tokens/tokens.json`, in the
  [Design Tokens Community Group](https://www.designtokens.org/) format (2025.10). Colours for
  light and dark, the fonts and type scale, spacing, radius, the focus ring and motion. It is the
  one source of every value; nothing else holds a colour or a size of its own.
- **Stylesheets** — `theme.css` (the tokens as CSS custom properties) and `tailwind-theme.css`
  (the Tailwind v4 theme on top of them) are generated from the tokens. `base.css` sets the page's
  colours and fonts, and `fonts.css` loads the self-hosted fonts.
- **Brand settings** — `applyBrand(brand)` checks a realm's brand settings and returns the theme
  stylesheet with them applied.
- **Static components** (`@qauth-labs/ui`) — native elements only: `Button`, the `Card` family,
  `Input`, `Label`, `FormField`, `Alert`, `ErrorPage`, `Link`, `VisuallyHidden`, `Heading`,
  `Text`, `PageShell`, `AppShell` and `CopyField`; for the admin screens (#678), `SettingRow`,
  `DataTable`, `KeyValueList` and `SecretValue`.
- **Interactive components** (`@qauth-labs/ui/interactive`) — built on
  [React Aria Components](https://react-spectrum.adobe.com/react-aria/): `Checkbox`, `Switch`,
  `Select`, `Dialog` and `SecretReveal`; for the admin screens, `DiffBeforeSave`, `StepUpDialog`,
  `ConfirmDialog` and `Tabs`.
- **Translation** (`@qauth-labs/ui/i18n`) — the message catalog every page takes its text from
  (`locales/en.json`), the locale a request is shown in, realm overrides and `LanguagePicker`.
  See [Translation](#translation).
- **Gallery** — `gallery/`, every export in every state, in light and dark (`nx run ui:gallery`).

The visual language is the qauth.dev website's: square corners, flat surfaces with hairline
edges, DM Sans for text, Instrument Serif for page and section headings, JetBrains Mono for code.

`libs/ui` imports no app code and no workspace library (the Nx tag `scope:ui` may depend on
nothing in the workspace).

All components forward standard DOM props and accept a `className` that is merged with the
component's base styles (via `clsx` + `tailwind-merge`), so callers can override or extend
styling without fighting specificity. `Card*`, `Input`, and `Label` forward refs.

## Two entry points

[ADR-020 §6](../../docs/adr/020-ui-surfaces-and-acceptance-criteria.md) gives `libs/ui` two entry
points, so a page that never hydrates still gets controls that work:

| Import                       | What it holds                                                                                        | Who uses it                                        |
| ---------------------------- | ---------------------------------------------------------------------------------------------------- | -------------------------------------------------- |
| `@qauth-labs/ui`             | The tokens and the static components: native elements only. It imports no component library.         | Every app; the ceremony app imports only this one. |
| `@qauth-labs/ui/interactive` | The components built on React Aria Components. Apps import them from here, never the library itself. | Apps that hydrate: the consoles and the portal.    |

A test (`src/entries.test.ts`) follows the static entry's imports and fails if it reaches
`react-aria-components` or any other component library. The translation entry,
`@qauth-labs/ui/i18n`, imports none either, so the ceremony app uses it too.

### React Compiler

[React Compiler](https://react.dev/learn/react-compiler), which memoizes components and hooks at
build time, is off in every front end. It was tried in December 2026 in the client builds of the
consoles, the developer portal and this library's gallery (#1558, #1592), and it cost more than it
gave:

|                            | Admin console | Account console | Developer portal |
| -------------------------- | ------------- | --------------- | ---------------- |
| Build                      | 9.6 → 23 s    | 3.5 → 7.2 s     | 2.8 → 5.5 s      |
| JavaScript of a page, gzip | +4 to 10%     | about +3%       | +1 to 3%         |

- **The gain is too small to see.** In Chromium at 4x CPU throttling, a key press in the admin
  console's client form took 2.9–3.2 ms of script instead of 5.9–6.9 ms. Both fit in one 16.7 ms
  frame. Small forms and page load did not change measurably.
- **It can show stale text.** It keeps what a component read from the clock while rendering until
  another input changes, so a user list left open showed an expired set-up link as pending.
- **`apps/ceremony-app` could gain nothing.** It renders on the server only (ADR-020 §6, "Spike
  result"), so nothing there renders a second time.

Try it again when a page is measurably slow because it re-renders, and measure that page. Until
then, a `useMemo`, `useCallback` or `memo` written by hand is what memoizes, so do not remove one
because a compiler would do its work.

### The add-app wizard

`@qauth-labs/ui/client-wizard` is the type-first add-app wizard (#603, ADR-020 §3 and §5
criterion 9), one component for the developer portal and the admin console. It asks what is being
built (a web app with a backend, a single-page app, a mobile or desktop app, an MCP server, an
agent or a machine client) and sets the client from the answer: its type, token endpoint
authentication method, redirect URI form, PKCE and DPoP. Its logic (`APP_PROFILES`, `planOf`,
`detailsProblems`) is plain data and functions, so a server test builds the same client payloads
the pages send. Its components use native controls and the static primitives, and import no
component library.

Each surface passes an `AppHost`: the environments the realm allows a new client (ADR-008), and
whether it sets DPoP, the agent flag and a key set. The developer portal sets none of them, so the
plan names them for the realm's admin (`forTheAdmin`). The last step shows the client, its secret
once when it authenticates with one, and the snippet for what was built (`snippetsForApp` of
`@qauth-labs/ui/sdk-snippets`). An MCP server is no client: the wizard hands it on to the resource
server registration.

`create` answers the client, a refusal with its `message`, or `mayExist: true` when nobody can tell
whether the client was made: its answer cannot be read, or none came. A `create` that throws counts
as the last. The wizard then says that the client may already exist, links to the client list, and
does not offer to create the client again.

```tsx
import { AddAppWizard, type AppHost } from '@qauth-labs/ui/client-wizard';

const host: AppHost = {
  environments: ['production'],
  setsDpop: false,
  setsAgent: false,
  setsKeys: false,
};

<AddAppWizard
  host={host}
  create={async (plan) => ({ ok: true, client: await createClient(plan) })}
  links={{
    clients: '/clients',
    advanced: '/clients/new?advanced',
    client: (id) => `/clients/${id}`,
  }}
/>;
```

## Translation

1.0 ships in English only, with the translation machinery in place
([ADR-020](../../docs/adr/020-ui-surfaces-and-acceptance-criteria.md) fork F). Every text of
`libs/ui`, the ceremony app and the consoles is a message of `locales/en.json`: a stable key
(`ceremony.error.ended.title`), an ICU MessageFormat message, and a description for translators.
FormatJS's `intl-messageformat` formats the messages on the server, with no client script.

```tsx
import {
  I18nProvider,
  resolveLocale,
  textDirection,
  useTranslator,
} from '@qauth-labs/ui/i18n';

// On the server, per request: the person's choice, Accept-Language, the realm's default, English.
const locale = resolveLocale({
  chosen: interaction.chosenLocale,
  acceptLanguage: request.headers.get('accept-language'),
});

<html lang={locale} dir={textDirection(locale)}>
  <I18nProvider locale={locale} overrides={realmStrings}>
    <Page />
  </I18nProvider>
</html>;

function Page() {
  const { t, rich, formatDate } = useTranslator();
  return <h1>{t('ceremony.title')}</h1>;
}
```

- `t(key, values)` gives a message as text; `rich(key, { tag: (chunks) => … })` renders its
  tags as elements. Keys are typed from `en.json`.
- `formatDate` and `formatNumber` use `Intl` in the page's locale.
- `resolveMessages(locale, overrides)` puts a realm's overrides for the locale over the catalog:
  ICU MessageFormat like the messages they replace, unknown keys ignored, tags the message does
  not have stripped, 1000 characters at most. An override that cannot be formatted, or that lacks
  a tag of its message, shows the catalog's message.
- `LanguagePicker` renders a form with a submit button per installed locale, which posts the
  locale and the hidden fields it is given to an operation that keeps the choice (the ceremony
  app's posts to the Interaction API's `interactions.locale.set`), and nothing while one locale is
  installed.
- `en-XA`, the test locale, is English accented and 30% longer; an app installs it for its
  checks only (`installedLocales({ pseudo: true })`).
- Outside an `I18nProvider`, components show English, so an app that has not moved to the
  catalog renders as before.

`@qauth-labs/ui/i18n/testing` holds the checks: the catalog's validity, the comparison of a
translation with English, and the extraction of the keys code uses. The lint rule
`qauth/jsx-no-literals` fails text written into the JSX of `libs/ui`, the ceremony app and the
consoles. The docs' [Add a language](https://docs.qauth.dev/extend/add-a-language/) guide walks
through a second language.

Every component renders on the server: a form control shows its label, its value and its error
in the HTML, with no effect running. Validation is the server's: an invalid control is marked
(`aria-invalid`) and described by its error, and the browser never blocks a submit.

### Hidden inputs and the proxy's policy

React Aria hides the real input of a checkbox or a switch, and the native `<select>` behind a
select, with an inline `style` attribute. The proxy's policy refuses inline styles (`style-src`
without `'unsafe-inline'`, ADR-019 Decision 5), so the attribute is lost from the server's HTML and
stays only on what React renders in the browser. `src/styles/interactive.css`, which `styles.css`
imports, has rules that hold in both:

- **A checkbox and a switch**: the real input lies over its whole label at `opacity: 0`, and
  React Aria's wrapper around it has no box (`display: contents`). A click on the label or on the
  input itself lands on the input, so a browser test finds the control by its role, clicks it and
  reads whether it is checked. It cannot click the label's words, which are under the input.
- **A select**: the native `<select>` only holds the value for the form, so it is hidden with
  Tailwind's `sr-only`.

None of them is `display: none`, so the real input stays focusable and in the accessibility tree.
The checkbox and the switch draw their state from the real input (`has-[:checked]`,
`:focus-visible`, `:disabled`, `aria-invalid`), never from a data attribute JavaScript sets, so
they are right with JavaScript off.

## Using it in an app

A Tailwind v4 app imports the design system right after Tailwind:

```css
@import 'tailwindcss';
@import '@qauth-labs/ui/styles.css';
```

That brings the fonts, the theme, the Tailwind theme, the base rules, the `dark:` variant, and an
`@source` for the library's components, so the app needs no `@source` line for them.

An app that serves a realm's brand stylesheet imports `fonts.css`, `tailwind.css`, `base.css` and
`interactive.css` instead of `styles.css`, and links the output of `applyBrand` where `theme.css`
would be.

A page with no Tailwind (the auth server's `/ui` pages) uses `theme.css` and `base.css` as they
are, and styles its own elements with the variables: `var(--background)`,
`var(--muted-foreground)`, `var(--font-sans)`, `var(--radius-control)`. `fonts.css` imports the
`@fontsource` packages by name, so it needs a bundler; a page served without one ships the woff2
files and its own `@font-face` rules.

### Light and dark

The theme follows the system's `prefers-color-scheme`. `data-theme="light"` or
`data-theme="dark"` on the root element overrides it, and on any other element fixes that subtree
to one mode. `color-scheme` follows, so form controls and scrollbars match.

The token utilities (`bg-card`, `text-foreground`) follow the nearest `data-theme`. The `dark:`
variant is decided from the root down, so inside a `data-theme="light"` subtree of a dark page it
still fires; prefer the token utilities. A realm with dark mode off puts `data-theme="light"` on
`<html>`, so both stay light.

## Tokens

| Group            | CSS variables                                                                                | Tailwind                                      |
| ---------------- | -------------------------------------------------------------------------------------------- | --------------------------------------------- |
| `color.surface`  | `--background`, `--card`, `--popover`, `--muted`, `--secondary`, `--accent`, `--*-surface`   | `bg-background`, `bg-card`, …                 |
| `color.text`     | `--foreground`, `--body`, `--muted-foreground`, `--primary-text`, `--*-foreground`           | `text-foreground`, `text-body`, …             |
| `color.primary`  | `--primary`, `--primary-hover`, `--primary-foreground`                                       | `bg-primary`, `text-primary-foreground`       |
| `color.brand`    | `--highlight` (the brand accent)                                                             | `text-highlight`                              |
| `color.feedback` | `--destructive`, `--success`                                                                 | `text-destructive`, `bg-success-surface`      |
| `color.line`     | `--border`, `--input`, `--ring`                                                              | `border-border`, `border-input`, `ring-ring`  |
| `font.*`         | `--font-sans`, `--font-display`, `--font-mono`, `--font-weight-*`, `--text-*`, `--leading-*` | `font-display`, `text-sm`, `leading-snug`     |
| `space.unit`     | `--spacing`                                                                                  | `p-4`, `gap-2`, …                             |
| `radius.*`       | `--radius-control`, `--radius-surface`, `--radius-full` (control and surface are 0: square)  | `rounded-control`, `rounded-surface`          |
| `focus.*`        | `--focus-ring-width`, `--focus-ring-offset`                                                  | —                                             |
| `motion.*`       | `--duration-fast`, `--duration-normal` (0ms under reduced motion), `--ease-standard`         | `duration-(--duration-fast)`, `ease-standard` |

Colour names follow the design system's (shadcn's) names, so the website and these apps share
them. `accent` is the hover and selected fill; the brand
accent is `highlight`.

**Modes.** Each colour's `$value` is its light value, and `$extensions.mode` holds `light` and
`dark`: the form [Terrazzo](https://terrazzo.app/) reads, so a Terrazzo build compiles the same
file. A test parses the file with `@terrazzo/parser` and checks it sees both modes. delurio's kit
for `libs/ui` (`graphs/kits/libs-ui`, #561) holds a copy of the file, and the dark values beside
it. `libs/ui` generates its own CSS: `applyBrand` builds a realm's stylesheet at run time with the
same code that builds `theme.css`, so the two cannot drift.

**Contrast.** Each text colour declares, under `$extensions["dev.qauth.ui"].contrast`, the
backgrounds it is drawn on and its floor: 4.5:1 for text, 3:1 for a control's edge and the focus
ring (WCAG 2.2, 1.4.3 and 1.4.11). A test checks every pair in light and dark.

**Changing a token.** Edit `tokens.json`, then run `pnpm nx test ui -u` to regenerate
`theme.css` and `tailwind-theme.css`, and `pnpm nx test docs-checks -- -u` for the copy in
delurio's kit. CI fails when the checked-in files differ from the tokens.

## Brand settings

Only four inputs may change a token:

| Setting    | Value                           | Checked                                                                                   |
| ---------- | ------------------------------- | ----------------------------------------------------------------------------------------- |
| `primary`  | `#rrggbb`, or `{ light, dark }` | its text (`primary-foreground`) reaches 4.5:1 on it, and on its hover shade, in each mode |
| `accent`   | `#rrggbb`, or `{ light, dark }` | it reaches 4.5:1 as text on the page, cards and muted fills, in each mode                 |
| `font`     | `'qauth'` or `'system'`         | one of the self-hosted or system fonts in `BRAND_FONTS`; it sets text and headings        |
| `darkMode` | `true` (default) or `false`     | `false` leaves the dark set out, so the pages stay light whatever the system prefers      |

The logo, per-locale strings and links are data, not tokens.

```ts
import { applyBrand, BrandError } from '@qauth-labs/ui';

try {
  const css = applyBrand({ primary: '#1d4ed8', darkMode: false });
  // Serve `css` in place of theme.css.
} catch (error) {
  if (error instanceof BrandError) console.log(error.issues); // every problem at once
}
```

`applyBrand` refuses any value that contains `url(`, `;`, `{` or `}`, a colour not written
`#rrggbb`, a font outside the list, and a setting it does not know. Links and text buttons use
the primary colour where it reaches 4.5:1 on the page in that mode, and the nearest lighter (dark
mode) or darker (light mode) shade of it that does where it does not. The result is plain CSS text: serve it as a stylesheet, in place of `theme.css`, never
beside it.

## Installation

This library is part of the QAuth monorepo and is automatically available to
other projects within the workspace.

```tsx
import {
  Button,
  Card,
  CardHeader,
  CardTitle,
  Input,
  Label,
  FormField,
} from '@qauth-labs/ui';
import { Checkbox, Dialog, Select } from '@qauth-labs/ui/interactive';
```

## Usage

### Button

```tsx
import { Button } from '@qauth-labs/ui';

<Button onClick={handleSave}>Save</Button>
<Button variant="outline" size="sm">Cancel</Button>
<Button variant="link">Learn more</Button>
<Button disabled>Submitting…</Button>
<Button loading>Saving</Button>
```

`ButtonProps` extends `React.ButtonHTMLAttributes<HTMLButtonElement>` and adds:

- `variant?: 'default' | 'secondary' | 'outline' | 'ghost' | 'destructive' | 'link'` (default `'default'`)
- `size?: 'default' | 'sm' | 'lg'` (default `'default'`)
- `loading?: boolean` — shows a spinner and `aria-busy`; the button stays in the tab order, is
  `aria-disabled`, and ignores clicks (a submit button does not submit)

### Card

```tsx
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
} from '@qauth-labs/ui';

<Card>
  <CardHeader>
    <CardTitle>Register an application</CardTitle>
    <CardDescription>Create OAuth client credentials.</CardDescription>
  </CardHeader>
  <CardContent>{/* … */}</CardContent>
</Card>;
```

Each `Card*` component is a `forwardRef` wrapper over the matching HTML element
(`div`/`h3`/`p`) and accepts that element's standard attributes plus `className`.

### Input and Label

```tsx
import { Input, Label } from '@qauth-labs/ui';

<Label htmlFor="email">Email</Label>
<Input id="email" type="email" placeholder="you@example.com" />

// Error state: set aria-invalid to drive the red focus/border styling.
<Input id="email" aria-invalid="true" />
```

`InputProps` is `InputHTMLAttributes<HTMLInputElement>`; `LabelProps` is
`LabelHTMLAttributes<HTMLLabelElement>`. Both forward refs.

### FormField

A layout wrapper that renders a `Label`, the control you pass as `children`, and
either an error or helper message beneath it. When `error` is set it takes
precedence over `helperText` and renders in the error color.

```tsx
import { FormField, Input } from '@qauth-labs/ui';

<FormField
  label="Email"
  htmlFor="email"
  error={errors.email}
  helperText="We'll never share it."
>
  <Input
    id="email"
    type="email"
    aria-invalid={errors.email ? 'true' : undefined}
  />
</FormField>;
```

`FormFieldProps`:

- `label: string`
- `htmlFor: string`
- `error?: string`
- `helperText?: string`
- `children: ReactNode`

### Alert

```tsx
import { Alert } from '@qauth-labs/ui';

<Alert variant="success" title="Saved">
  The client's redirect URIs were updated.
</Alert>;
```

`variant` is `info` (default), `success`, `warning` or `error`. `info` and `success` are `status`
regions, `warning` and `error` are `alert` regions; a `role` prop replaces it. Until React Aria's
toast is stable, `Alert` is the toast too.

### ErrorPage

```tsx
import { ErrorPage, PageShell } from '@qauth-labs/ui';

<PageShell>
  <ErrorPage
    title="This link has expired"
    description="Sign-in links work for 10 minutes."
    action="Go back to the app and sign in again."
    traceId={traceId}
  />
</PageShell>;
```

The one design of an error, info or expired page (ADR-020 §3): what happened, what to do, and the
trace id. Every prop is a string and is written as text, so a `detail` that holds markup shows as
characters; never pass anything an attacker could use. `traceIdLabel` translates "Trace ID".

### Link, Heading, Text, VisuallyHidden and PageShell

```tsx
import { Heading, Link, PageShell, Text, VisuallyHidden } from '@qauth-labs/ui';

<PageShell header={<RealmLogo />} footer={<Link href="/terms">Terms</Link>}>
  <Heading level={1}>Sign in</Heading>
  <Text tone="muted" size="sm">
    New here? <Link href="/register">Create an account</Link>
  </Text>
  <button type="button">
    <CloseIcon aria-hidden="true" />
    <VisuallyHidden>Close</VisuallyHidden>
  </button>
</PageShell>;
```

`PageShell` is one column, phone first: full width with a margin on a phone, `max-w-md` and
centred on a larger screen; the content is the `main` landmark. `Heading` takes the rank
(`level`, 1–6), never a size; 1–3 use the display serif. A `Link` with `target="_blank"` gets
`rel="noopener noreferrer"`.

### AppShell

```tsx
import { AppShell, Button, Heading } from '@qauth-labs/ui';

<AppShell
  layout="desktop-first"
  header={<span className="font-semibold">Admin console</span>}
  headerActions={
    <Button variant="ghost" size="sm">
      Sign out
    </Button>
  }
  navigationLabel="Admin"
  navigation={
    <ul>
      <li>
        <a href="/realms">Realms</a>
      </li>
      <li>
        <a href="/clients" aria-current="page">
          Clients
        </a>
      </li>
    </ul>
  }
>
  <Heading level={1}>Clients</Heading>
</AppShell>;
```

The page around a console's screens (ADR-020 §5, criterion 7): a skip link, the header
(`banner`), the navigation (a `nav` named by `navigationLabel`, `Main` by default), the content
(`main`) and an optional footer. Tab reaches the skip link first; it stays clipped out of sight
until it has focus, and Enter moves focus to the content. `layout="phone-first"` (the default, for the
account console) is one column at most `max-w-2xl` wide, the navigation a row of links under the
header. `layout="desktop-first"` (the admin console) puts the navigation in a column beside the
content from the `lg` breakpoint and above it on a phone, so the page still works at 360 px. The
navigation is a list of links: its items wrap, each link is at least 40 px tall, and the current
page's (`aria-current="page"`) is bold. A page with nothing to navigate, such as a signed-out
page, leaves `navigation` out and gets no `nav`. Use `PageShell` for a single screen, such as a
ceremony page.

### CopyField

```tsx
<CopyField label="Client ID" value={client.clientId} />
```

A read-only value with a copy button named "Copy <label>", its visible text and then the label; a
copy is announced. The value renders on the server; the button needs JavaScript and a secure context.

### Checkbox and Switch

```tsx
import { Checkbox, Switch } from '@qauth-labs/ui/interactive';

<Checkbox name="remember" value="yes" defaultChecked description="For 30 days.">
  Remember this device
</Checkbox>
<Switch checked={on} onChange={setOn} error={errors.mfa}>Require a passkey</Switch>
```

Props: `children` (the label), `name`, `value`, `checked` / `defaultChecked`, `onChange(checked)`,
`disabled`, `required`, `invalid`, `error`, `description`, `id`, `autoFocus`, `className`. The input
lies over the label, so a link goes in the `description`, never in the label.

### Select

```tsx
import { Select } from '@qauth-labs/ui/interactive';

<Select
  label="Language"
  name="locale"
  defaultValue="en"
  options={[
    { value: 'en', label: 'English' },
    { value: 'ja', label: '日本語' },
  ]}
/>;
```

Props: `label`, `options` (`{ value, label, disabled? }`), `name`, `value` / `defaultValue`,
`onChange(value)`, `placeholder`, `disabled`, `required`, `invalid`, `error`, `description`,
`autoFocus`, `className`. The list opens only with JavaScript; a page that never hydrates uses a
native `<select>`.

### Dialog and SecretReveal

```tsx
import { Dialog } from '@qauth-labs/ui/interactive';

{
  confirming ? (
    <Dialog
      variant="alertdialog"
      title="Delete this client?"
      dismissible={!busy}
      onClose={() => setConfirming(false)}
      footer={
        <Button variant="destructive" loading={busy} onClick={remove}>
          Delete client
        </Button>
      }
    >
      <p>This cannot be undone.</p>
    </Dialog>
  ) : null;
}
```

A dialog is open while it is mounted. It moves focus into itself, cycles Tab inside, hides the
page behind it from screen readers, and returns focus to the opener when it closes. `dismissible`
(default true) lets Escape and the backdrop close it; `variant="alertdialog"` is described by its
body and never closes on the backdrop. `SecretReveal` shows a client's id and its one-time secret
in a dialog that cannot be dismissed, and takes the secret off the page when the page is left, before
a browser keeps it for Back; `onForget` drops it from the parent's state. `useForgetOnPageHide`
does the same for any other value a page shows once. A dialog renders nothing on the server.

### Admin screens: settings, diff, step-up and lists

The admin console's settings screens (ADR-020 §5 criteria 1 and 2, #678). Each takes plain data:
the settings metadata the admin API generates (#589) and the change preview it answers. The server
computes the diff and its class, so no component decides what is a security change. Every one of
them shows a secret as "Set" or "Not set", never its value (`SecretValue`, `isSecretSet`).

```tsx
import { SettingRow } from '@qauth-labs/ui';

<SettingRow
  setting={setting} // { path, summary, docs, default, secret } from the settings metadata
  label="Minimum password length"
  value={policies.password.minLength}
  control={(field) => <Input {...field} name="minLength" type="number" />}
/>;
```

`SettingRow` shows the label, the control, the one-sentence explanation, a "Learn more" link to
docs.qauth.dev (an `https://` link only) and a "Not the default" mark, with the default, when the
value differs from it. The control gets the row's `id` and `aria-describedby`.

```tsx
import { DiffBeforeSave, StepUpDialog } from '@qauth-labs/ui/interactive';

<DiffBeforeSave
  preview={preview} // the admin API's realms.policies.preview answer
  labelOf={(path) => labels[path]}
  onSave={save}
  onCancel={backToEditing}
  saving={saving}
  error={error}
  stepUp={stepUp} // { state, onStart(note), onOpen, onClose }: the admin console's useSettingsStepUp
/>;
```

`DiffBeforeSave` lists the preview's changes, old and new value side by side, each marked as
tightening, loosening or neutral and as a security change or an ordinary one. Save opens
`StepUpDialog` when the preview says the save needs an approval (`needsStepUp(preview)`: the
preview needs one, or it or a change of it is of class `security`); otherwise it calls `onSave`.
Save calls `stepUp.onOpen` first, so the page starts a fresh step-up, and a `null` state, once the
operation ran, closes the dialog. `StepUpDialog` says the operation needs `qauth:admin:security` and a fresh passkey, takes an
optional note to the approvers (at most `STEP_UP_NOTE_MAX_LENGTH`, 500, characters; the approval
page quotes it), and follows the step-up through `state`: `ready`, `pending`, `waiting` (with
"Waiting for a second admin" when the preview makes a second admin mandatory), `failed` and
`signInAgain`.

`ConfirmDialog` asks the admin to type a phrase, such as the realm's name, before a destructive
action; its button stays disabled until the phrase matches. `DataTable` sorts, filters and pages
by links and a `GET` form, so a page that never hydrates works the same; a `secret` column shows
only whether a value is set, and never calls its `cell`. `Tabs` and `KeyValueList` complete the
set.

## Keyboard and states

Each component's TSDoc says its role, its keyboard behaviour and its states. In short:

| Component                                                                                | Keyboard                                                              | Focus | Disabled | Invalid | Loading |
| ---------------------------------------------------------------------------------------- | --------------------------------------------------------------------- | ----- | -------- | ------- | ------- |
| `Button`                                                                                 | Tab; Enter and Space activate                                         | yes   | yes      | —       | yes     |
| `Input` (in a `FormField`)                                                               | Tab; typing                                                           | yes   | yes      | yes     | —       |
| `Link`                                                                                   | Tab; Enter follows                                                    | yes   | —        | —       | —       |
| `CopyField`                                                                              | Tab to the button; Enter or Space copies                              | yes   | —        | —       | —       |
| `Checkbox`, `Switch`                                                                     | Tab; Space turns it on or off                                         | yes   | yes      | yes     | —       |
| `Select`                                                                                 | Tab; Enter, Space or the arrows open; arrows, a letter, Enter, Escape | yes   | yes      | yes     | —       |
| `Dialog`, `SecretReveal`, `StepUpDialog`, `ConfirmDialog`                                | Tab and Shift+Tab cycle inside; Escape closes while dismissible       | —     | —        | —       | —       |
| `Tabs`                                                                                   | Tab to the selected tab; arrows move between tabs                     | yes   | yes      | —       | —       |
| `DataTable`                                                                              | Tab through its sort links, filter and page links                     | yes   | —        | —       | yes     |
| `DiffBeforeSave`                                                                         | Tab to its buttons; Save opens the step-up dialog when needed         | yes   | yes      | —       | yes     |
| `SettingRow`                                                                             | The control's own; Tab reaches its docs link                          | yes   | yes      | yes     | —       |
| `Alert`, `ErrorPage`, `Heading`, `Text`, `VisuallyHidden`, `PageShell`, `Card*`, `Label` | none: not focusable                                                   | —     | —        | —       | —       |
| `KeyValueList`, `SecretValue`                                                            | none: not focusable                                                   | —     | —        | —       | —       |
| `AppShell`                                                                               | Tab reaches its skip link first; Enter moves focus to the content     | —     | —        | —       | —       |

## Gallery

`gallery/` is a dev and test page that is never built or shipped. Each route (`/button`,
`/checkbox`, `/dialog`, …) shows one component in every state it has, in a light and a dark
panel; `?theme=dark` fixes the whole page, so a dialog or a select's list, which open in a portal
on `<body>`, show that mode too. Each state of a dialog also has a page of its own that shows it
open, with no click (`/dialog/alertdialog?theme=dark`); the links under its cell lead there. The cells named `focus` draw the focus ring from the gallery's
stylesheet, as a page can focus only one element at a time.

```bash
pnpm nx run ui:gallery                                   # http://localhost:4400
pnpm nx run ui:gallery --port 4410 --host <address>     # another port and interface
```

`gallery/src/registry.tsx` lists the pages, and a test checks that it names every export of both
entry points, and nothing else: a new export needs a gallery page. `apps/ui-checks/pages.json`
registers every gallery page and state, and `pnpm nx run ui:ui-checks` runs the browser checks of
#557 on them: axe-core's WCAG 2.2 A and AA rules in light and dark, a keyboard pass, the phone
layout at 360 and 320 px, the page mirrored right to left, and a screenshot comparison. A change that moves pixels on purpose needs
new baselines (`pnpm nx run ui-checks:update-snapshots`, see `apps/ui-checks/README.md`); a new
page or state goes in `pages.json` too. delurio's state gallery (#567) will run in the same
Playwright project.

The JSX of `libs/ui` and of every app is linted for accessibility (Oxlint's `jsx-a11y` rules,
`.oxlintrc.json`): `pnpm nx lint ui` fails on an `<img>` without `alt`, a label with no control or
a click handler with no keyboard.

Class names say start and end, never left and right (`ms-2`, `pe-4`, `text-start`, `border-s`,
`inset-e-0`), so a page in Arabic or Hebrew mirrors: the lint rule `qauth/no-physical-direction`
fails the physical ones in `libs/ui` and the apps built with it, and names the logical one. A
utility with no logical form, such as `translate-x-4`, needs an `rtl:` counterpart where the side
matters (the switch's thumb has one). The `mirror` suite of `apps/ui-checks` lays every registered
page out right to left and fails what keeps its side.

## API

`@qauth-labs/ui`, the static entry:

| Export                                                              | Kind      | Notes                                             |
| ------------------------------------------------------------------- | --------- | ------------------------------------------------- |
| `Alert`, `AlertProps`, `AlertVariant`                               | component | Info, success, warning, error; `status` / `alert` |
| `Button`                                                            | component | `variant` / `size` / `loading` + all attributes   |
| `ButtonProps`                                                       | type      | Props for `Button`                                |
| `CopyField`, `CopyFieldProps`                                       | component | A value with a copy button                        |
| `ErrorPage`, `ErrorPageProps`                                       | component | Error, info or expired page; text only            |
| `Heading`, `HeadingProps`, `HeadingLevel`                           | component | `h1`…`h6` by `level`                              |
| `Link`, `LinkProps`                                                 | component | `forwardRef`; a native `<a href>`                 |
| `PageShell`, `PageShellProps`                                       | component | One column, phone first; `header` / `footer`      |
| `Text`, `TextProps`                                                 | component | Body text; `as`, `tone`, `size`                   |
| `VisuallyHidden`, `VisuallyHiddenProps`                             | component | `sr-only` text                                    |
| `Card`, `CardHeader`, `CardTitle`, `CardDescription`, `CardContent` | component | `forwardRef` element wrappers                     |
| `Input`                                                             | component | `forwardRef`; `aria-invalid` drives error styling |
| `InputProps`                                                        | type      | `= InputHTMLAttributes<HTMLInputElement>`         |
| `Label`                                                             | component | `forwardRef`                                      |
| `LabelProps`                                                        | type      | `= LabelHTMLAttributes<HTMLLabelElement>`         |
| `FormField`                                                         | component | Label + control + error/helper wrapper            |
| `FormFieldProps`                                                    | type      | Props for `FormField`                             |
| `buttonVariants`                                                    | function  | The button's classes, for a link styled as one    |
| `applyBrand`, `BrandError`, `BRAND_FONTS`                           | function  | A realm's brand stylesheet; see Brand settings    |
| `COLOR_TOKENS`, `STATIC_TOKENS`, `contrastFailures`                 | data      | The tokens, flattened, and the contrast check     |
| `contrastRatio`, `oklchToRgb`, `parseHex`                           | function  | The colour maths the contrast check uses          |
| `SettingRow`, `SettingRowProps`, `SettingMetadata`                  | component | A setting with its explanation, docs link, mark   |
| `SettingControlProps`                                               | type      | The `id` and `aria-describedby` of its control    |
| `DataTable`, `DataTableProps`, `DataTableColumn`                    | component | Sort, filter and cursor paging by links           |
| `DataTableSort`, `DataTableFilter`                                  | type      | A table's sort order and its filter form          |
| `KeyValueList`, `KeyValueListProps`, `KeyValueItem`                 | component | A `<dl>` of names and values; masks a secret      |
| `SecretValue`, `SecretValueProps`, `isSecretSet`                    | component | "Set" or "Not set", never the value               |

`@qauth-labs/ui/interactive`, the React Aria entry:

| Export                                                           | Kind      | Notes                                                    |
| ---------------------------------------------------------------- | --------- | -------------------------------------------------------- |
| `Checkbox`, `CheckboxProps`                                      | component | A real checkbox input; label, help, error                |
| `Switch`, `SwitchProps`                                          | component | A real `role="switch"` input; label, help, error         |
| `Select`, `SelectProps`, `SelectOption`                          | component | A button and a list box, with a hidden native `<select>` |
| `Dialog`, `DialogProps`                                          | component | Modal `dialog` or `alertdialog`; open while mounted      |
| `SecretReveal`, `SecretRevealProps`                              | component | A client's id and one-time secret, in a dialog           |
| `useForgetOnPageHide`                                            | hook      | Drops a value shown once when the page is left           |
| `DiffBeforeSave`, `DiffBeforeSaveProps`                          | component | The preview's changes before a save; opens the step-up   |
| `ChangePreviewData`, `ChangePreviewEntryData`, `ChangeDirection` | type      | The admin API's change preview, as plain data            |
| `needsStepUp`                                                    | function  | Whether a preview's save needs the step-up               |
| `StepUpDialog`, `StepUpDialogProps`                              | component | The step-up of a security operation, with a note         |
| `StepUpState`, `StepUpApproval`, `STEP_UP_NOTE_MAX_LENGTH`       | type      | Where the step-up stands; what the preview says          |
| `ConfirmDialog`, `ConfirmDialogProps`                            | component | An `alertdialog` with a typed confirmation               |
| `Tabs`, `TabsProps`, `TabItem`                                   | component | A tab list and its panels                                |

The stylesheets: `styles.css`, which imports `fonts.css`, `theme.css`, `tailwind.css` (with
`tailwind-theme.css`), `base.css` and `interactive.css`; and `tokens.json`.

## Development

### Running unit tests

```bash
pnpm nx test ui
```

`pnpm nx test ui -u` regenerates `src/styles/theme.css` and `src/styles/tailwind-theme.css` from
the tokens.

The component tests (`*.browser.test.tsx`) run in headless Chromium, through Vitest Browser Mode:
they find each control by its role and accessible name, and press and type as a person does. Install
the browser once with `pnpm exec playwright install chromium-headless-shell`.
`src/form-controls.ssr.test.tsx` renders every form control with `renderToString`, and
`src/interactive/interactive-css.browser.test.tsx` drops React Aria's inline styles, as the policy does,
and checks that `interactive.css` lays a checkbox's and a switch's input over its label, hides the
native select and keeps the inputs focusable.

## License

Apache-2.0
