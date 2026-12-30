/**
 * The gallery's registry: one entry per page (`/<id>`), each naming the exports of `libs/ui` it
 * shows and rendering every state they have. `registry.browser.test.tsx` checks that the registry lists
 * every export of both entry points, and nothing else.
 */
import { type ReactNode, useId, useState } from 'react';

import {
  AddAppWizard,
  AppCreatedStep,
  type AppDetails,
  AppDetailsStep,
  type AppHost,
  AppReviewStep,
  type AppType,
  AppTypeStep,
  type ClientPlan,
  detailsFor,
  detailsProblems,
  environmentsWithin,
  planOf,
  ResourceServerStep,
  WizardSteps,
} from '../../src/client-wizard/index';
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
  DataTable,
  type DataTableColumn,
  ErrorPage,
  FormField,
  Heading,
  Input,
  isSecretSet,
  KeyValueList,
  Label,
  Link,
  oklchToRgb,
  PageShell,
  parseHex,
  SecretValue,
  type SettingMetadata,
  SettingRow,
  STATIC_TOKENS,
  Text,
  VisuallyHidden,
} from '../../src/index';
import {
  type ChangePreviewData,
  Checkbox,
  CommandPalette,
  type CommandPaletteGroup,
  ConfirmDialog,
  Dialog,
  DiffBeforeSave,
  looksLikeToken,
  needsStepUp,
  SecretReveal,
  Select,
  STEP_UP_NOTE_MAX_LENGTH,
  type StepUpApproval,
  StepUpDialog,
  type StepUpState,
  Switch,
  Tabs,
  type TokenInspection,
  TokenInspectionPanel,
  TokenInspector,
} from '../../src/interactive/index';

/** The entry point an export comes from. */
export type EntryPoint = 'static' | 'interactive' | 'client-wizard';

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
const FOCUS_NOTE =
  'The focus cells draw the focus ring from the gallery stylesheet.';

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
                  <a
                    href="#app-shell"
                    aria-current={index === 1 ? 'page' : undefined}
                  >
                    {section}
                  </a>
                </li>
              ))}
            </ul>
          )
        }
        footer={<Link href="#app-shell">Terms</Link>}
      >
        <Heading level={1}>
          {signedOut ? 'You are signed out' : sections[1]}
        </Heading>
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
  return {
    name,
    overlay,
    render: () => <OpenOnClick label={label}>{overlay}</OpenOnClick>,
  };
}

/** The palette's sample results: accounts and clients, as a console's search gives them. */
const PALETTE_GROUPS: CommandPaletteGroup[] = [
  {
    id: 'users',
    label: 'Accounts',
    results: [
      {
        id: 'u1',
        label: 'Ada Lovelace',
        description: 'ada@example.com',
        href: '#users/u1',
      },
      {
        id: 'u2',
        label: 'Adam Smith',
        description: 'adam@example.com',
        href: '#users/u2',
      },
    ],
  },
  {
    id: 'clients',
    label: 'Clients',
    results: [
      {
        id: 'c1',
        label: 'Ada billing',
        description: 'app-7d1f0c',
        href: '#clients/c1',
      },
    ],
  },
];

/** The start of a JWT, as a pasted token begins. */
const PALETTE_TOKEN = 'eyJhbGciOiJFUzM4NCIsImtpZCI6ImsxIn0.eyJzdWIiOiJhZGEifQ.';

/** A palette state shown open, on a page of its own, with `query` searched at once. */
function paletteState(
  name: string,
  label: string,
  query: string,
  search: (
    query: string
  ) => Promise<readonly CommandPaletteGroup[]> = async () => PALETTE_GROUPS
): GalleryState {
  return overlayState(name, label, (close) => (
    <CommandPalette
      isOpen
      onOpenChange={(open) => {
        if (!open) close();
      }}
      defaultQuery={query}
      search={search}
      onNavigate={() => undefined}
      searchPageHref="#search"
      tokenInspectorHref="#token-inspector"
      shortcut={false}
    />
  ));
}

const SAMPLE_INSPECTION: TokenInspection = {
  tokenType: 'access_token',
  key: {
    kid: 'realm-key-2026-12',
    algorithm: 'ES384',
    purpose: 'token_signing',
    state: 'active',
  },
  subject: '0193f2c4-5d6e-7f80-9a1b-2c3d4e5f6a7b',
  client_id: 'app-7d1f0c',
  audience: ['https://api.example.com'],
  scopes: ['openid', 'invoices:read'],
  jti: '0193f2c4-8a9b-7c0d-8e1f-2a3b4c5d6e7f',
  sid: '0193f2c4-1a2b-7c3d-8e4f-5a6b7c8d9e0f',
  issuedAt: '2026-12-20T10:00:00.000Z',
  expiresAt: '2026-12-20T10:15:00.000Z',
  expired: false,
  revocation: { token: false, session: false, key: false },
};

const ENDED_INSPECTION: TokenInspection = {
  ...SAMPLE_INSPECTION,
  key: { ...SAMPLE_INSPECTION.key, state: 'retired' },
  expired: true,
  revocation: { token: true, session: true, key: true },
};

/** The sample's inspection: every pasted token reads as the sample. */
async function inspectSample() {
  return { kind: 'inspected', inspection: SAMPLE_INSPECTION } as const;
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
          bg
            ? contrastRatio(oklchToRgb(fg[mode]), oklchToRgb(bg[mode])).toFixed(
                2
              )
            : '?';
        return {
          key: `${fg.path} ${bgPath}`,
          fg,
          bgPath,
          min: rule.min,
          ratio,
        };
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
      <table className="w-full table-fixed border-collapse text-start">
        <colgroup>
          <col className="w-[32%]" />
          <col className="w-[32%]" />
          <col className="w-[12%]" />
          <col className="w-[12%]" />
          <col className="w-[12%]" />
        </colgroup>
        <thead>
          <tr>
            <th className="py-1 pe-2">Text</th>
            <th className="py-1 pe-2">On</th>
            <th className="py-1 pe-2">Floor</th>
            <th className="py-1 pe-2">Light</th>
            <th className="py-1">Dark</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.key} className="border-border border-t">
              <td className="py-1 pe-2 font-mono break-all">{row.fg.cssVar}</td>
              <td className="py-1 pe-2 font-mono break-all">{row.bgPath}</td>
              <td className="py-1 pe-2">{row.min}</td>
              <td className="py-1 pe-2">{row.ratio('light')}</td>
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
        Fonts: <code>{Object.keys(BRAND_FONTS).join(', ')}</code>.{' '}
        <code>parseHex</code> reads <code>#1d4ed8</code> as{' '}
        <code>{JSON.stringify(parseHex('#1d4ed8'))}</code>.
      </Text>
      <Text size="sm">A refused brand lists every problem at once:</Text>
      <ul className="list-disc ps-5">
        {refused.map((issue) => (
          <li key={issue}>{issue}</li>
        ))}
      </ul>
      <Text size="sm">
        The first lines of{' '}
        <code>
          applyBrand(&#123; primary: &apos;#1d4ed8&apos;, darkMode: false
          &#125;)
        </code>
        :
      </Text>
      <pre className="bg-muted p-3 text-xs break-all whitespace-pre-wrap">
        {css.split('\n').slice(0, 12).join('\n')}
      </pre>
    </div>
  );
}

/** Settings metadata as the admin API generates it (#589): the samples the admin pages use. */
const MIN_LENGTH: SettingMetadata = {
  path: 'password.minLength',
  summary:
    'The fewest characters (Unicode code points, after NFC normalisation) a new password may have.',
  docs: 'https://docs.qauth.dev/reference/realm-policies/#password',
  default: 15,
  secret: false,
};

const SMTP_PASSWORD: SettingMetadata = {
  path: 'mail.smtp.password',
  summary: 'The password the smtp transport signs in with.',
  docs: 'https://docs.qauth.dev/reference/realm-policies/#mail',
  default: null,
  secret: true,
};

function SettingRowSample({
  setting = MIN_LENGTH,
  label = 'Minimum password length',
  value,
  error,
  disabled,
}: {
  setting?: SettingMetadata;
  label?: string;
  value: unknown;
  error?: string;
  disabled?: boolean;
}) {
  return (
    <div className="max-w-xl">
      <SettingRow
        setting={setting}
        label={label}
        value={value}
        error={error}
        control={(field) => (
          <Input
            {...field}
            type={setting.secret ? 'password' : 'number'}
            autoComplete={setting.secret ? 'new-password' : undefined}
            defaultValue={setting.secret ? '' : String(value)}
            aria-invalid={error ? 'true' : undefined}
            disabled={disabled}
          />
        )}
      />
    </div>
  );
}

interface SampleUser {
  id: string;
  email: string;
  verified: boolean;
  lastSignIn: string;
  totpSecret: string | null;
}

const USERS: readonly SampleUser[] = [
  {
    id: 'u1',
    email: 'ada@example.com',
    verified: true,
    lastSignIn: '2026-12-15 09:12',
    totpSecret: 'JBSWY3DPEHPK3PXP',
  },
  {
    id: 'u2',
    email: 'grace.hopper@example.com',
    verified: false,
    lastSignIn: '2026-12-02 17:40',
    totpSecret: null,
  },
  {
    id: 'u3',
    email: 'katherine@example.com',
    verified: true,
    lastSignIn: '2026-11-28 08:03',
    totpSecret: 'KRSXG5CTMVRXEZLU',
  },
];

const USER_COLUMNS: readonly DataTableColumn<SampleUser>[] = [
  {
    key: 'email',
    header: 'Email',
    sortable: true,
    rowHeader: true,
    cell: (user) => <Link href={`#user-${user.id}`}>{user.email}</Link>,
  },
  { key: 'verified', header: 'Verified', sortable: true },
  { key: 'lastSignIn', header: 'Last sign-in', sortable: true },
  { key: 'totpSecret', header: 'Authenticator', secret: true },
];

function DataTableSample({
  rows = USERS,
  state,
  filter = '',
}: {
  rows?: readonly SampleUser[];
  state?: 'ready' | 'loading' | 'failed';
  filter?: string;
}) {
  return (
    <DataTable
      caption="Users"
      columns={USER_COLUMNS}
      rows={rows}
      rowKey={(user) => user.id}
      sort={{ column: 'email', direction: 'ascending' }}
      sortHref={({ column, direction }) => `?sort=${column}&order=${direction}`}
      filter={{
        label: 'Filter by email',
        name: 'q',
        value: filter,
        keep: { sort: 'email' },
      }}
      pages={{ previous: '?cursor=cHJldg', next: '?cursor=bmV4dA' }}
      state={state}
      error={{
        message: 'The admin API did not answer.',
        traceId: '4bf92f3577b34da6',
        retryHref: '?',
      }}
    />
  );
}

/** A preview as the admin API answers it (#589). */
function preview(
  changes: ChangePreviewData['changes'],
  twoAdmin: ChangePreviewData['twoAdmin'] = null,
  eligibleApprovers: number | null = null
): ChangePreviewData {
  const security = changes.some((change) => change.class === 'security');
  return {
    class: security ? 'security' : 'write',
    approvalRequired: security,
    twoAdmin: security ? (twoAdmin ?? 'recommended') : null,
    eligibleApprovers: security ? (eligibleApprovers ?? 2) : null,
    changes,
  };
}

const TIGHTENING = preview([
  {
    path: 'password.minLength',
    before: 15,
    after: 20,
    direction: 'tightening',
    class: 'write',
    secret: false,
  },
  {
    path: 'mail.fromName',
    before: 'QAuth',
    after: 'Example Inc.',
    direction: 'neutral',
    class: 'write',
    secret: false,
  },
]);

const LOOSENING = preview([
  {
    path: 'password.minLength',
    before: 15,
    after: 10,
    direction: 'loosening',
    class: 'security',
    secret: false,
  },
  {
    path: 'accounts.allowSignUp',
    before: false,
    after: true,
    direction: 'loosening',
    class: 'security',
    secret: false,
  },
]);

const WITH_SECRET = preview(
  [
    {
      path: 'mail.smtp.host',
      before: 'smtp.example.com',
      after: 'mail.example.net',
      direction: 'neutral',
      class: 'security',
      secret: false,
    },
    {
      path: 'mail.smtp.password',
      before: 'set',
      after: 'set',
      direction: 'neutral',
      class: 'security',
      secret: true,
    },
  ],
  'mandatory',
  0
);

const SETTING_LABELS: Record<string, string> = {
  'password.minLength': 'Minimum password length',
  'mail.fromName': 'Sender name',
  'accounts.allowSignUp': 'Let people sign up',
  'mail.smtp.host': 'SMTP server',
  'mail.smtp.password': 'SMTP password',
};

function DiffBeforeSaveSample({
  value,
  saving,
  failed,
}: {
  value: ChangePreviewData;
  saving?: boolean;
  failed?: boolean;
}) {
  const [stepUp, setStepUp] = useState<StepUpState>({ kind: 'ready' });
  return (
    <div className="max-w-2xl">
      <DiffBeforeSave
        preview={value}
        labelOf={(path) => SETTING_LABELS[path]}
        onSave={() => undefined}
        onCancel={() => undefined}
        saving={saving}
        error={
          failed
            ? {
                message:
                  'The realm changed since the preview: review it again.',
                traceId: '00f067aa0ba902b7',
              }
            : undefined
        }
        stepUp={{
          state: stepUp,
          onStart: () =>
            setStepUp({ kind: 'waiting', approvalUrl: '#diff-before-save' }),
          onClose: () => setStepUp({ kind: 'ready' }),
        }}
      />
    </div>
  );
}

const RECOMMENDED: StepUpApproval = {
  twoAdmin: 'recommended',
  eligibleApprovers: 2,
};
const MANDATORY: StepUpApproval = {
  twoAdmin: 'mandatory',
  eligibleApprovers: 2,
};

function stepUpState(
  name: string,
  label: string,
  approval: StepUpApproval,
  state: StepUpState
): GalleryState {
  return overlayState(name, label, (close) => (
    <StepUpDialog
      approval={approval}
      state={state}
      onStart={() => undefined}
      onClose={close}
    >
      <Text size="sm">
        Minimum password length: from 15 to 10, which loosens it.
      </Text>
    </StepUpDialog>
  ));
}

/** The developer portal: its developer API sets none of the operator's settings (#603). */
const PORTAL_HOST: AppHost = {
  environments: ['production'],
  setsDpop: false,
  setsAgent: false,
  setsKeys: false,
};

/** The admin console of a realm whose clients may be development ones. */
const CONSOLE_HOST: AppHost = {
  environments: environmentsWithin('development'),
  setsDpop: true,
  setsAgent: true,
  setsKeys: true,
};

const WIZARD_LINKS = {
  clients: '#clients',
  advanced: '#advanced',
  client: (id: string) => `#client-${id}`,
};

function noCreate() {
  return Promise.resolve({
    ok: false as const,
    message: 'The gallery creates no client.',
  });
}

function wizardDetails(
  type: AppType,
  host: AppHost,
  change: Partial<AppDetails>
) {
  return { ...detailsFor(type, host), name: 'Notes', ...change };
}

/** A plan the gallery shows: the answer's defaults with sample details. */
function samplePlan(
  type: AppType,
  host: AppHost,
  change: Partial<AppDetails>
): ClientPlan {
  const plan = planOf(type, wizardDetails(type, host, change), host);
  if (plan === undefined) throw new Error(`${type} makes no client`);
  return plan;
}

const AGENT_PLAN = samplePlan('agent', PORTAL_HOST, {
  description: 'Reads and files notes for the people who sign in.',
  redirectUris: 'https://agent.example.com/callback',
});
const MACHINE_PLAN = samplePlan('machine', PORTAL_HOST, {
  name: 'Nightly export',
  scopes: 'notes:read',
});
const SPA_PLAN = samplePlan('spa', PORTAL_HOST, {
  redirectUris: 'https://notes.example.com/callback',
});

function DetailsSample({
  type,
  host,
  change,
  problems,
}: {
  type: AppType;
  host: AppHost;
  change: Partial<AppDetails>;
  problems?: Parameters<typeof AppDetailsStep>[0]['problems'];
}) {
  const [details, setDetails] = useState(() =>
    wizardDetails(type, host, change)
  );
  return (
    <AppDetailsStep
      type={type}
      host={host}
      details={details}
      problems={problems}
      onChange={setDetails}
      onChooseBackend={() => undefined}
      onBack={() => undefined}
      onContinue={() => undefined}
    />
  );
}

function TypeStepSample({ missing }: { missing?: boolean }) {
  const [selected, setSelected] = useState<AppType | undefined>(undefined);
  return (
    <AppTypeStep
      selected={selected}
      missing={missing}
      links={WIZARD_LINKS}
      onSelect={setSelected}
      onContinue={() => undefined}
    />
  );
}

function confirmState(
  name: string,
  label: string,
  props: { pending?: boolean; error?: { message: string; traceId?: string } }
): GalleryState {
  return overlayState(name, label, (close) => (
    <ConfirmDialog
      title="Delete the realm example?"
      phrase="example"
      confirmLabel="Delete realm"
      onConfirm={close}
      onCancel={close}
      {...props}
    >
      <p>
        Its users, clients, keys and events are deleted. This cannot be undone.
      </p>
    </ConfirmDialog>
  ));
}

export const REGISTRY: readonly GalleryEntry[] = [
  // The static entry: @qauth-labs/ui.
  {
    id: 'alert',
    title: 'Alert',
    entry: 'static',
    exports: ['Alert'],
    notes:
      'An alert is not focusable and has no disabled, invalid or loading state.',
    states: (['info', 'success', 'warning', 'error'] as const).map(
      (variant) => ({
        name: variant,
        render: () => (
          <Alert
            variant={variant}
            title={`${variant.charAt(0).toUpperCase()}${variant.slice(1)}`}
          >
            <p>The message says what happened and what to do.</p>
          </Alert>
        ),
      })
    ),
  },
  {
    id: 'app-shell',
    title: 'AppShell',
    entry: 'static',
    exports: ['AppShell'],
    notes:
      'The page around a console: it has no focus, disabled, invalid or loading state. Tab from a panel’s top reaches its skip link, which shows while it has focus.',
    states: [
      {
        name: 'phone-first',
        render: () => <AppShellSample layout="phone-first" />,
      },
      {
        name: 'desktop-first',
        render: () => <AppShellSample layout="desktop-first" />,
      },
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
            <a
              href="#button"
              className={buttonVariants({ variant: 'outline' })}
            >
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
    exports: [
      'Card',
      'CardContent',
      'CardDescription',
      'CardHeader',
      'CardTitle',
    ],
    notes:
      'A card is a surface: it has no focus, disabled, invalid or loading state.',
    states: [
      {
        name: 'default',
        render: () => (
          <Card className="max-w-sm">
            <CardHeader>
              <CardTitle>Register an application</CardTitle>
              <CardDescription>
                Create OAuth client credentials.
              </CardDescription>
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
      {
        name: 'default',
        render: () => <CopyField label="Client ID" value="app-7d1f0c" />,
      },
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
    notes:
      'An error page renders text only: it has no focus, disabled, invalid or loading state.',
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
      {
        name: 'invalid',
        render: () => <FormFieldSample error="Enter a full email address." />,
      },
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
      {
        name: 'focus',
        render: () => <InputSample defaultValue="ada@example.com" />,
      },
      { name: 'disabled', render: () => <InputSample disabled /> },
      {
        name: 'invalid',
        render: () => <InputSample aria-invalid="true" defaultValue="ada@" />,
      },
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
      {
        name: 'focus',
        render: () => <Link href="#link">Forgot your password?</Link>,
      },
    ],
  },
  {
    id: 'page-shell',
    title: 'PageShell',
    entry: 'static',
    exports: ['PageShell'],
    notes:
      'The page around a screen: it has no focus, disabled, invalid or loading state.',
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
    notes:
      'A function, not a component: the page shows what it returns and what it refuses.',
    states: [{ name: 'default', render: () => <BrandSample /> }],
  },

  {
    id: 'data-table',
    title: 'DataTable',
    entry: 'static',
    exports: ['DataTable'],
    notes:
      'Sorting, filtering and paging are links and a GET form, so a state is a page address: there is no disabled or invalid state, and the focus ring is the browser’s own on each link.',
    states: [
      { name: 'default', render: () => <DataTableSample /> },
      {
        name: 'filtered',
        render: () => <DataTableSample rows={USERS.slice(0, 1)} filter="ada" />,
      },
      {
        name: 'empty',
        render: () => <DataTableSample rows={[]} filter="nobody" />,
      },
      {
        name: 'loading',
        render: () => <DataTableSample rows={[]} state="loading" />,
      },
      {
        name: 'failed',
        render: () => <DataTableSample rows={[]} state="failed" />,
      },
    ],
  },
  {
    id: 'key-value-list',
    title: 'KeyValueList',
    entry: 'static',
    exports: ['KeyValueList'],
    notes: 'Read-only facts: no focus, disabled, invalid or loading state.',
    states: [
      {
        name: 'default',
        render: () => (
          <KeyValueList
            aria-label="Client"
            items={[
              {
                key: 'id',
                label: 'Client ID',
                value: 'app-7d1f0c',
                mono: true,
              },
              { key: 'type', label: 'Type', value: 'Web app with a backend' },
              {
                key: 'issuer',
                label: 'Issuer',
                value: 'https://auth.example.com/realms/example',
                mono: true,
              },
            ]}
          />
        ),
      },
      {
        name: 'with a secret',
        render: () => (
          <KeyValueList
            aria-label="Mail transport"
            items={[
              {
                key: 'host',
                label: 'SMTP server',
                value: 'smtp.example.com',
                mono: true,
              },
              {
                key: 'password',
                label: 'SMTP password',
                value: 'set',
                secret: true,
              },
              {
                key: 'key',
                label: 'Resend API key',
                value: 'not set',
                secret: true,
              },
            ]}
          />
        ),
      },
    ],
  },
  {
    id: 'secret-value',
    title: 'SecretValue',
    entry: 'static',
    exports: ['SecretValue', 'isSecretSet'],
    notes:
      'Text: no focus, disabled, invalid or loading state. It never shows a value.',
    states: [
      {
        name: 'set',
        render: () => (
          <Text size="sm">
            SMTP password: <SecretValue value="set" /> (isSecretSet:{' '}
            {String(isSecretSet('set'))})
          </Text>
        ),
      },
      {
        name: 'not set',
        render: () => (
          <Text size="sm">
            Resend API key: <SecretValue value="not set" /> (isSecretSet:{' '}
            {String(isSecretSet('not set'))})
          </Text>
        ),
      },
    ],
  },
  {
    id: 'setting-row',
    title: 'SettingRow',
    entry: 'static',
    exports: ['SettingRow'],
    notes: `Loading belongs to the screen, and focus to the control. ${FOCUS_NOTE}`,
    states: [
      { name: 'default', render: () => <SettingRowSample value={15} /> },
      {
        name: 'not the default',
        render: () => <SettingRowSample value={10} />,
      },
      {
        name: 'secret',
        render: () => (
          <SettingRowSample
            setting={SMTP_PASSWORD}
            label="SMTP password"
            value="set"
          />
        ),
      },
      { name: 'focus', render: () => <SettingRowSample value={12} /> },
      {
        name: 'disabled',
        render: () => <SettingRowSample value={15} disabled />,
      },
      {
        name: 'invalid',
        render: () => (
          <SettingRowSample
            value={4}
            error="A minimum length must be 8 or more."
          />
        ),
      },
    ],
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
            <Checkbox
              name="news"
              defaultChecked
              description="Once a month at most."
            >
              Send me product news
            </Checkbox>
          </div>
        ),
      },
      {
        name: 'focus',
        render: () => <Checkbox defaultChecked>Remember this device</Checkbox>,
      },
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
      {
        name: 'focus',
        render: () => <Switch defaultChecked>Email me at each sign-in</Switch>,
      },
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
        render: () => (
          <Switch error="Your realm requires this setting.">
            Require a passkey
          </Switch>
        ),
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
            <Select
              label="Language"
              options={LANGUAGES}
              placeholder="Choose a language"
            />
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
            <Select
              label="Language"
              options={LANGUAGES}
              defaultValue="en"
              disabled
            />
          </div>
        ),
      },
      {
        name: 'invalid',
        render: () => (
          <div className="max-w-sm">
            <Select
              label="Language"
              options={LANGUAGES}
              error="Choose a language."
            />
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
          <p>
            This cannot be undone. Escape cancels; the backdrop does nothing.
          </p>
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
          <p>
            Neither Escape nor the backdrop closes it while the action runs.
          </p>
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
    exports: ['SecretReveal', 'useForgetOnPageHide'],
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
        <SecretReveal
          title="Client created"
          clientId="app-7d1f0c"
          onDone={close}
        />
      )),
    ],
  },
  {
    id: 'tabs',
    title: 'Tabs',
    entry: 'interactive',
    exports: ['Tabs'],
    notes: `Tabs have no invalid or loading state. ${FOCUS_NOTE}`,
    states: [
      {
        name: 'default',
        render: () => (
          <Tabs
            label="Client"
            tabs={[
              {
                id: 'settings',
                label: 'Settings',
                content: <Text>The client’s settings.</Text>,
              },
              {
                id: 'secrets',
                label: 'Secrets',
                content: <Text>Its secrets.</Text>,
              },
              {
                id: 'sessions',
                label: 'Sessions',
                content: <Text>Its sessions.</Text>,
              },
            ]}
          />
        ),
      },
      {
        name: 'focus',
        render: () => (
          <Tabs
            label="Realm"
            defaultSelected="hosts"
            tabs={[
              {
                id: 'policies',
                label: 'Policies',
                content: <Text>The realm’s policies.</Text>,
              },
              {
                id: 'hosts',
                label: 'Hosts',
                content: <Text>The realm’s hosts.</Text>,
              },
            ]}
          />
        ),
      },
      {
        name: 'disabled',
        render: () => (
          <Tabs
            label="Client with a disabled tab"
            tabs={[
              {
                id: 'settings',
                label: 'Settings',
                content: <Text>The client’s settings.</Text>,
              },
              {
                id: 'secrets',
                label: 'Secrets',
                content: <Text>A public client has no secret.</Text>,
                disabled: true,
              },
            ]}
          />
        ),
      },
    ],
  },
  {
    id: 'diff-before-save',
    title: 'DiffBeforeSave',
    entry: 'interactive',
    exports: ['DiffBeforeSave', 'needsStepUp'],
    notes: `Save opens the step-up dialog for a security change (needsStepUp: ${String(needsStepUp(LOOSENING))} for the loosening sample, ${String(needsStepUp(TIGHTENING))} for the tightening one); its states are on the StepUpDialog page. It has no invalid state, and its focus belongs to its buttons.`,
    states: [
      {
        name: 'write',
        render: () => <DiffBeforeSaveSample value={TIGHTENING} />,
      },
      {
        name: 'security',
        render: () => <DiffBeforeSaveSample value={LOOSENING} />,
      },
      {
        name: 'with a secret',
        render: () => <DiffBeforeSaveSample value={WITH_SECRET} />,
      },
      {
        name: 'nothing changed',
        render: () => <DiffBeforeSaveSample value={preview([])} />,
      },
      {
        name: 'loading',
        render: () => <DiffBeforeSaveSample value={TIGHTENING} saving />,
      },
      {
        name: 'failed',
        render: () => <DiffBeforeSaveSample value={TIGHTENING} failed />,
      },
    ],
  },
  {
    id: 'step-up-dialog',
    title: 'StepUpDialog',
    entry: 'interactive',
    exports: ['StepUpDialog', 'STEP_UP_NOTE_MAX_LENGTH'],
    notes: `Each state has a page of its own that shows it open, in light or dark (the links under it). The note takes at most ${STEP_UP_NOTE_MAX_LENGTH} characters. Focus, disabled and invalid belong to the controls inside it.`,
    states: [
      stepUpState('ready', 'Open, ready', RECOMMENDED, { kind: 'ready' }),
      stepUpState('mandatory', 'Open, second admin mandatory', MANDATORY, {
        kind: 'ready',
      }),
      stepUpState(
        'single admin',
        'Open, no other admin',
        { twoAdmin: 'mandatory', eligibleApprovers: 0 },
        { kind: 'ready' }
      ),
      stepUpState('pending', 'Open, filing', RECOMMENDED, { kind: 'pending' }),
      stepUpState('waiting', 'Open, waiting', RECOMMENDED, {
        kind: 'waiting',
        approvalUrl: '#step-up-dialog',
      }),
      stepUpState(
        'waiting for a second admin',
        'Open, waiting for a second admin',
        MANDATORY,
        {
          kind: 'waiting',
          approvalUrl: '#step-up-dialog',
        }
      ),
      stepUpState('failed', 'Open, failed', RECOMMENDED, {
        kind: 'failed',
        message: 'The approval was declined.',
        traceId: '4bf92f3577b34da6',
      }),
      stepUpState('sign in again', 'Open, sign in again', RECOMMENDED, {
        kind: 'signInAgain',
        url: '#step-up-dialog',
      }),
    ],
  },
  {
    id: 'confirm-dialog',
    title: 'ConfirmDialog',
    entry: 'interactive',
    exports: ['ConfirmDialog'],
    notes:
      'Each state has a page of its own that shows it open, in light or dark (the links under it). The confirm button is disabled until the phrase is typed; focus and invalid belong to the controls inside it.',
    states: [
      confirmState('ready', 'Open a typed confirmation', {}),
      confirmState('pending', 'Open, deleting', { pending: true }),
      confirmState('failed', 'Open, failed', {
        error: {
          message: 'The realm still has live sessions.',
          traceId: '00f067aa0ba902b7',
        },
      }),
    ],
  },
  {
    id: 'command-palette',
    title: 'CommandPalette',
    entry: 'interactive',
    exports: ['CommandPalette', 'looksLikeToken'],
    notes: `Each open state has a page of its own (the links under it). The closed cell is the trigger, a link to the search page that Ctrl+K or ⌘K turns into the palette; only one palette on a page takes the shortcut, so the cells here leave it off. "searching" is the loading state; the palette has no disabled or invalid state. A pasted token is never searched (looksLikeToken: ${String(looksLikeToken(PALETTE_TOKEN))} for the token state's query).`,
    states: [
      {
        name: 'closed',
        render: () => (
          <CommandPalette
            search={async () => PALETTE_GROUPS}
            onNavigate={() => undefined}
            searchPageHref="#search"
            shortcut={false}
          />
        ),
      },
      paletteState('open', 'Open the palette', ''),
      paletteState('results', 'Open with results', 'ada'),
      paletteState(
        'searching',
        'Open, searching',
        'ada',
        () => new Promise(() => undefined)
      ),
      paletteState('no results', 'Open with no results', 'zzz', async () => []),
      paletteState('failed', 'Open, failed', 'ada', async () => {
        throw new Error('The search failed.');
      }),
      paletteState('token', 'Open with a pasted token', PALETTE_TOKEN),
    ],
  },
  {
    id: 'token-inspector',
    title: 'TokenInspector',
    entry: 'interactive',
    exports: ['TokenInspector', 'TokenInspectionPanel'],
    notes:
      'The paste box and its answer. The token is sent once and forgotten: the answer never shows it. Focus belongs to the field and the button; the button is disabled while an inspection runs; a token another realm issued gets one sentence and nothing more.',
    states: [
      {
        name: 'empty',
        render: () => <TokenInspector inspect={inspectSample} />,
      },
      {
        name: 'inspected',
        render: () => (
          <TokenInspector
            inspect={inspectSample}
            defaultAnswer={{ kind: 'inspected', inspection: SAMPLE_INSPECTION }}
            renderAuthorityTree={() => (
              <Text size="sm">
                The Authority Tree beta shows the token's place in its tree
                here.
              </Text>
            )}
          />
        ),
      },
      {
        name: 'ended',
        render: () => <TokenInspectionPanel inspection={ENDED_INSPECTION} />,
      },
      {
        name: 'not issued',
        render: () => (
          <TokenInspector
            inspect={inspectSample}
            defaultAnswer={{ kind: 'not-issued' }}
          />
        ),
      },
      {
        name: 'limited',
        render: () => (
          <TokenInspector
            inspect={inspectSample}
            defaultAnswer={{ kind: 'limited' }}
          />
        ),
      },
      {
        name: 'failed',
        render: () => (
          <TokenInspector
            inspect={inspectSample}
            defaultAnswer={{ kind: 'failed' }}
          />
        ),
      },
    ],
  },
  {
    id: 'add-app-wizard',
    title: 'AddAppWizard',
    entry: 'client-wizard',
    exports: [
      'AddAppWizard',
      'AppTypeStep',
      'AppDetailsStep',
      'ResourceServerStep',
      'WizardSteps',
      'APP_PROFILES',
      'APP_TYPES',
      'CLIENT_ENVIRONMENTS',
      'DETAILS_LIMITS',
      'TOKEN_EXCHANGE_GRANT',
      'authMethodOf',
      'detailsFor',
      'detailsProblems',
      'environmentOf',
      'environmentsWithin',
      'isAppType',
      'isSecretMethod',
      'keysAsked',
      'linesOf',
      'planOf',
      'profileOf',
      'redirectUriProblem',
      'scopesOf',
      'showsSecret',
    ],
    notes:
      'The wizard’s first steps: what is being built, the details of three answers (a single-page app on the developer portal, an agent on the admin console, and a web app whose details were refused) and the MCP server’s answer. Its constants and functions plan the client these steps make and have no state of their own. The controls are native, so focus is the focus ring of base.css; nothing here is disabled or loading (the review page shows its loading state).',
    states: [
      {
        name: 'default',
        render: () => (
          <AddAppWizard
            host={PORTAL_HOST}
            create={noCreate}
            links={WIZARD_LINKS}
          />
        ),
      },
      { name: 'invalid', render: () => <TypeStepSample missing /> },
      {
        name: 'details, single-page app',
        render: () => (
          <DetailsSample
            type="spa"
            host={PORTAL_HOST}
            change={{ redirectUris: 'https://notes.example.com/callback' }}
          />
        ),
      },
      {
        name: 'details, agent on the admin console',
        render: () => (
          <DetailsSample
            type="agent"
            host={CONSOLE_HOST}
            change={{ redirectUris: 'https://agent.example.com/callback' }}
          />
        ),
      },
      {
        name: 'details, refused',
        render: () => (
          <DetailsSample
            type="web"
            host={PORTAL_HOST}
            change={{
              name: '',
              redirectUris: 'http://localhost:3000/callback',
            }}
            problems={detailsProblems(
              'web',
              wizardDetails('web', PORTAL_HOST, {
                name: '',
                redirectUris: 'http://localhost:3000/callback',
              }),
              PORTAL_HOST
            )}
          />
        ),
      },
      {
        name: 'steps',
        render: () => (
          <WizardSteps
            current="review"
            steps={['type', 'details', 'review', 'created']}
          />
        ),
      },
      {
        name: 'MCP server',
        render: () => (
          <ResourceServerStep links={{}} onBack={() => undefined} />
        ),
      },
    ],
  },
  {
    id: 'app-review-step',
    title: 'AppReviewStep and AppCreatedStep',
    entry: 'client-wizard',
    exports: ['AppReviewStep', 'AppCreatedStep'],
    notes:
      'The wizard’s last steps: the review before the client is created, also while it is created and after the server refused it, and the created client with its secret once, as a public client and as an agent that signs with a key. The controls are native, so focus is the focus ring of base.css; the review has no invalid state of its own (the details step refuses what is wrong).',
    states: [
      {
        name: 'default',
        render: () => (
          <AppReviewStep
            plan={AGENT_PLAN}
            onBack={() => undefined}
            onCreate={() => undefined}
          />
        ),
      },
      {
        name: 'loading',
        render: () => (
          <AppReviewStep
            plan={SPA_PLAN}
            busy
            onBack={() => undefined}
            onCreate={() => undefined}
          />
        ),
      },
      {
        name: 'failed',
        render: () => (
          <AppReviewStep
            plan={MACHINE_PLAN}
            error="The realm does not allow the scope notes:read."
            onBack={() => undefined}
            onCreate={() => undefined}
          />
        ),
      },
      {
        name: 'created, with a secret',
        render: () => (
          <AppCreatedStep
            plan={MACHINE_PLAN}
            client={{
              id: 'c-1',
              clientId: 'app-7d1f0c',
              name: 'Nightly export',
              clientSecret: 'qs_9b2e4c1d7a5f3e8b0c6d2a4f1e7b9c3d',
            }}
            issuer="https://auth.example.com/realms/acme"
            links={WIZARD_LINKS}
          />
        ),
      },
      {
        name: 'created, public client',
        render: () => (
          <AppCreatedStep
            plan={SPA_PLAN}
            client={{ id: 'c-2', clientId: 'app-1a2b3c', name: 'Notes' }}
            issuer="https://auth.example.com/realms/acme"
            links={WIZARD_LINKS}
          />
        ),
      },
      {
        name: 'created, agent',
        render: () => (
          <AppCreatedStep
            plan={AGENT_PLAN}
            client={{
              id: 'c-3',
              clientId: 'app-9f8e7d',
              name: 'Notes',
              clientSecret: 'qs_never_shown_to_a_key_client',
            }}
            issuer="https://auth.example.com/realms/acme"
            links={WIZARD_LINKS}
          />
        ),
      },
    ],
  },
];
