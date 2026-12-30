/**
 * The two files every check reads: `pages.json`, where each UI project registers the pages it
 * serves, and `a11y-allowlist.json`, the known accessibility exceptions, each with its reason.
 * The ceremony pages' own files (flows, size budgets) are read by `ceremony.ts`.
 * Pure: no browser and no Playwright, so the unit tests and the Playwright configuration share it.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { z } from 'zod';

/** The project's root, `apps/ui-checks`. */
export const UI_CHECKS_ROOT = join(
  dirname(fileURLToPath(import.meta.url)),
  '..'
);

/** The repository's root. */
export const WORKSPACE_ROOT = join(UI_CHECKS_ROOT, '../..');

export const PAGES_FILE = join(UI_CHECKS_ROOT, 'pages.json');
export const ALLOWLIST_FILE = join(UI_CHECKS_ROOT, 'a11y-allowlist.json');

export const kebab = z
  .string()
  .regex(
    /^[a-z0-9]+(-[a-z0-9]+)*$/,
    'must be kebab-case: lower-case letters, digits and dashes'
  );

/** A path on the app's own origin: no scheme, no host, no `..` segment. */
export const sitePath = z
  .string()
  .regex(/^\/[^\s]*$/, 'must start with `/`')
  .refine((path) => !path.startsWith('//'), 'must not start with `//`')
  // A URL parser reads `\` as `/`, so `/\host/x` is another host.
  .refine((path) => !path.includes('\\'), 'must not hold a backslash')
  .refine(
    (path) => !path.split(/[/?#]/).includes('..'),
    'must not hold a `..` segment'
  );

/** A BCP 47 language tag, such as `de`, `pt-BR` or `en-XA`. */
const languageTag = z
  .string()
  .regex(
    /^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8})*$/,
    'must be a BCP 47 language tag, such as de-CH'
  );

const stateSchema = z
  .object({
    /** The state's name, unique on its page. */
    name: kebab,
    /** The URL that shows the page in this state, on the app's origin. */
    path: sitePath,
    /**
     * The language the checks ask for, as the browser's locale (its `Accept-Language`): the app
     * shows the page in it when it has the locale installed. The ceremony app's test locale `en-XA`
     * (accented and 30% longer, #574) shows that a page's text comes from the catalog and still
     * fits a phone. Such a state has no visual baseline, in the gallery either: its text is
     * machine-made, and the phone check is what it is for.
     */
    locale: languageTag.optional(),
    /**
     * The status the page answers with, for an error page of the app that is served as one: a path
     * it does not serve (`404`), a read refused for too many requests (`429`) or one that failed
     * (`503`). Every other page answers 2xx.
     */
    status: z.number().int().min(400).max(599).optional(),
  })
  .strict();

/**
 * What a ceremony page may need JavaScript for: a passkey, the wallet's QR code and a required
 * bot challenge, whose puzzle the page's own script solves (#644). Every other step (password,
 * TOTP, email code, new password) works without it (ADR-020 §5 criterion 5, ADR-019
 * Decision 5).
 */
export const REQUIRES_JS_FOR = ['passkey', 'wallet', 'bot-challenge'] as const;
export type RequiresJsFor = (typeof REQUIRES_JS_FOR)[number];

const pageSchema = z
  .object({
    /** The page's id, unique in its app. */
    id: kebab,
    /** The URL of the page's default state, on the app's origin. */
    path: sitePath,
    /** Further states, each with a URL of its own. */
    states: z.array(stateSchema).default([]),
    /**
     * The page needs JavaScript: the no-JavaScript suite skips it, and the size suite still
     * measures it. Only on a ceremony page, and only with `requiresJsFor`.
     */
    requiresJs: z.literal(true).optional(),
    /** What it needs JavaScript for: a passkey, the wallet's QR code or a bot challenge. */
    requiresJsFor: z.enum(REQUIRES_JS_FOR).optional(),
  })
  .strict()
  .refine(
    (page) =>
      (page.requiresJs === undefined) === (page.requiresJsFor === undefined),
    {
      message: `requiresJs and requiresJsFor go together: a page needs JavaScript only for ${REQUIRES_JS_FOR.join(' or ')}`,
      path: ['requiresJs'],
    }
  );

/** A loopback origin: the checks start the app's server and drive it on this machine only. */
const loopbackOrigin = z.url().refine((value) => {
  const url = new URL(value);
  return (
    url.protocol === 'http:' &&
    url.hostname === '127.0.0.1' &&
    url.port !== '' &&
    url.pathname === '/' &&
    url.search === '' &&
    url.hash === ''
  );
}, 'must be an origin on 127.0.0.1 with a port, such as http://127.0.0.1:4410');

const appSchema = z
  .object({
    /** The Nx project that serves the pages; its `ui-checks` target runs the checks. */
    project: kebab,
    description: z.string().min(1),
    /**
     * How the checks start the app: a shell command run from `cwd` (relative to the repository's
     * root) that serves `url` until it is stopped.
     */
    server: z
      .object({
        command: z.string().min(1),
        cwd: z
          .string()
          .regex(/^[a-z0-9._/-]+$/, 'must be a repository-relative path')
          .refine(
            (cwd) => !cwd.split('/').includes('..'),
            'must not leave the repository'
          ),
        url: loopbackOrigin,
      })
      .strict(),
    /**
     * Other listed apps whose servers a run on this one starts too: an end-to-end test of this app
     * goes on to their pages, as from a brand saved in the admin console to the sign-in page that
     * shows it (#1599). Their own pages are not checked in that run.
     */
    alsoServes: z.array(kebab).min(1).optional(),
    pages: z.array(pageSchema).min(1),
    /**
     * A CSS selector for parts of the pages whose controls draw a focus ring all the time, as a
     * picture of the focus state (the gallery's `focus` cells). There the keyboard check cannot
     * see focus arrive, so it does not judge whether focus is visible; it still requires each
     * control to be reachable, and no trap.
     */
    staticFocusRing: z.string().min(1).optional(),
    /**
     * Its pages are ceremony pages (ADR-020 §5 criterion 5): each is checked with JavaScript off
     * and against its size budget, and may request nothing from another origin and run no inline
     * script (`no-js` and `size` suites).
     */
    ceremony: z.literal(true).optional(),
  })
  .strict();

const pagesFileSchema = z
  .object({
    apps: z.array(appSchema),
  })
  .strict()
  .superRefine((file, ctx) => {
    const unique = (
      values: string[],
      what: string,
      path: (string | number)[]
    ) => {
      const seen = new Set<string>();
      for (const value of values) {
        if (seen.has(value))
          ctx.addIssue({
            code: 'custom',
            message: `${what} ${value} twice`,
            path,
          });
        seen.add(value);
      }
    };
    unique(
      file.apps.map((app) => app.project),
      'lists the project',
      ['apps']
    );
    unique(
      file.apps.map((app) => new URL(app.server.url).port),
      'serves two apps on port',
      ['apps']
    );
    file.apps.forEach((app, a) => {
      for (const name of app.alsoServes ?? []) {
        if (
          name === app.project ||
          !file.apps.some((other) => other.project === name)
        ) {
          ctx.addIssue({
            code: 'custom',
            message: `also serves ${name}, which is not another app the file lists`,
            path: ['apps', a, 'alsoServes'],
          });
        }
      }
      // Whatever the path's spelling, the checks open only the app's own origin.
      const origin = new URL(app.server.url).origin;
      for (const path of app.pages.flatMap((page) => [
        page.path,
        ...page.states.map((state) => state.path),
      ])) {
        if (new URL(path, app.server.url).origin !== origin) {
          ctx.addIssue({
            code: 'custom',
            message: `registers ${path}, which leaves ${origin}`,
            path: ['apps', a, 'pages'],
          });
        }
      }
      unique(
        app.pages.map((page) => page.id),
        'lists the page',
        ['apps', a, 'pages']
      );
      app.pages.forEach((page, p) => {
        if (page.requiresJs && !app.ceremony) {
          ctx.addIssue({
            code: 'custom',
            message: `marks ${page.id} requiresJs, but ${app.project} has no ceremony pages`,
            path: ['apps', a, 'pages', p, 'requiresJs'],
          });
        }
      });
      unique(
        app.pages.flatMap((page) => [
          page.path,
          ...page.states.map((state) =>
            state.locale === undefined
              ? state.path
              : `${state.path} in ${state.locale}`
          ),
        ]),
        'registers the path',
        ['apps', a, 'pages']
      );
      app.pages.forEach((page, p) =>
        unique(
          ['default', ...page.states.map((state) => state.name)],
          'names the state',
          ['apps', a, 'pages', p, 'states']
        )
      );
    });
  });

export type PagesFile = z.infer<typeof pagesFileSchema>;
export type RegisteredApp = PagesFile['apps'][number];

/** One page in one state: what each check runs on. */
export interface PageTarget {
  /** The Nx project that serves it. */
  app: string;
  page: string;
  /** `default` for the page's own path. */
  state: string;
  /** `<app>/<page>` or `<app>/<page>/<state>`: the name in test titles, the allowlist and files. */
  id: string;
  /** The absolute URL. */
  url: string;
  /** The path on the app's origin. */
  path: string;
  /** The language the browser asks for (`Accept-Language`); none sets the browser's own. */
  locale?: string;
  /** Whether it is a ceremony page: its app sets `ceremony`. */
  ceremony: boolean;
  /** What the page needs JavaScript for, when it does (`requiresJsFor`). */
  requiresJsFor?: RequiresJsFor;
}

/** Parses the text of `pages.json`; throws a message naming every problem. */
export function parsePages(text: string): PagesFile {
  const result = pagesFileSchema.safeParse(JSON.parse(text));
  if (!result.success)
    throw new Error(`pages.json: ${z.prettifyError(result.error)}`);
  return result.data;
}

export function loadPages(file = PAGES_FILE): PagesFile {
  return parsePages(readFileSync(file, 'utf8'));
}

/**
 * Whether a page at `url` may answer `status`: the `status` its state in `pages.json` names, or
 * any 2xx for every other page, registered or not.
 */
export function answersAsRegistered(
  file: PagesFile,
  url: string,
  status: number
): boolean {
  const named = file.apps
    .flatMap((app) =>
      app.pages.flatMap((page) =>
        page.states.map((state) => ({
          ...state,
          url: new URL(state.path, app.server.url).href,
        }))
      )
    )
    .find((state) => state.url === url && state.status !== undefined)?.status;
  return named === undefined
    ? status >= 200 && status <= 299
    : status === named;
}

/** Every page and state of one app, each with its absolute URL. */
export function targetsOf(app: RegisteredApp): PageTarget[] {
  return app.pages.flatMap((page) => [
    target(app, page, 'default', page.path),
    ...page.states.map((state) =>
      target(app, page, state.name, state.path, state.locale)
    ),
  ]);
}

function target(
  app: RegisteredApp,
  page: RegisteredApp['pages'][number],
  state: string,
  path: string,
  locale?: string
): PageTarget {
  return {
    app: app.project,
    page: page.id,
    state,
    id:
      state === 'default'
        ? `${app.project}/${page.id}`
        : `${app.project}/${page.id}/${state}`,
    url: new URL(path, app.server.url).href,
    path,
    ...(locale === undefined ? {} : { locale }),
    ceremony: app.ceremony === true,
    ...(page.requiresJsFor === undefined
      ? {}
      : { requiresJsFor: page.requiresJsFor }),
  };
}

/**
 * The one app the visual check keeps baselines of: libs/ui's component gallery. ADR-020 §5
 * criterion 8 asks for visual regression tests of the components. The apps' pages are built from
 * them and have none: one change to a shared part redrew hundreds of full-page images.
 */
export const BASELINE_APP = 'ui';

/**
 * Whether the visual check compares the target with a baseline: every page and state of
 * `BASELINE_APP` but one shown in another language, whose text is machine-made (the test
 * locale's) and is checked by the phone, keyboard and accessibility checks instead.
 */
export function hasBaseline(target: PageTarget): boolean {
  return target.app === BASELINE_APP && target.locale === undefined;
}

/**
 * The apps a run checks: `UI_CHECKS_APP`, a comma-separated list of projects (each project's
 * `ui-checks` target sets its own name), or none when it is unset or empty. An unknown name
 * throws, so a typo cannot pass by checking nothing.
 */
export function selectApps(
  file: PagesFile,
  selection: string | undefined
): RegisteredApp[] {
  const names = (selection ?? '')
    .split(',')
    .map((name) => name.trim())
    .filter((name) => name !== '');
  return names.map((name) => {
    const app = file.apps.find((candidate) => candidate.project === name);
    if (!app) {
      const known = file.apps.map((candidate) => candidate.project).join(', ');
      throw new Error(
        `UI_CHECKS_APP names ${name}, which pages.json does not list (${known})`
      );
    }
    return app;
  });
}

/**
 * The apps whose servers a run on `apps` starts: those apps, and the ones they also serve
 * (`alsoServes`), each once.
 */
export function servedApps(
  file: PagesFile,
  apps: readonly RegisteredApp[]
): RegisteredApp[] {
  const names = new Set(
    apps.flatMap((app) => [app.project, ...(app.alsoServes ?? [])])
  );
  return file.apps.filter((app) => names.has(app.project));
}

const allowlistEntrySchema = z
  .object({
    /** The page and state, as `PageTarget.id`: `ui/tokens` or `ui/dialog/alertdialog`. */
    page: z.string().regex(/^[a-z0-9-]+\/[a-z0-9-]+(\/[a-z0-9-]+)?$/),
    /** The axe rule id, such as `color-contrast`. */
    rule: z.string().regex(/^[a-z0-9-]+$/),
    /**
     * The element, as axe's selector for it (the `target` it reports, its parts joined with a
     * space). Without it, the entry covers every element the rule flags on the page.
     */
    target: z.string().min(1).optional(),
    /**
     * The phone width it applies to, for the phone check's `target-size` scan. Without it, the
     * entry applies to the full scan at desktop width, in both colour schemes.
     */
    width: z.number().int().positive().optional(),
    /** Why the exception stands, and what would lift it. */
    reason: z.string().min(20, 'needs a reason of at least a sentence'),
  })
  .strict();

const allowlistSchema = z
  .object({
    entries: z.array(allowlistEntrySchema),
  })
  .strict();

export type AllowlistEntry = z.infer<typeof allowlistEntrySchema>;

export function parseAllowlist(text: string): AllowlistEntry[] {
  const result = allowlistSchema.safeParse(JSON.parse(text));
  if (!result.success) {
    throw new Error(`a11y-allowlist.json: ${z.prettifyError(result.error)}`);
  }
  return result.data.entries;
}

export function loadAllowlist(file = ALLOWLIST_FILE): AllowlistEntry[] {
  return parseAllowlist(readFileSync(file, 'utf8'));
}

/** The entries of one check: the desktop scan (`width` left out) or the phone width given. */
export function entriesAt(
  entries: readonly AllowlistEntry[],
  width: number | undefined
): AllowlistEntry[] {
  return entries.filter((entry) => entry.width === width);
}

/** What an axe result needs to be matched against the allowlist. */
export interface RuleFinding {
  rule: string;
  /** The selector of each element the rule flags. */
  targets: readonly string[];
}

/**
 * Splits findings into the ones the allowlist covers and the rest. `used` collects the entries
 * that covered something, across calls, for `staleEntries`.
 */
export function applyAllowlist(
  findings: readonly RuleFinding[],
  entries: readonly AllowlistEntry[],
  page: string,
  used: Set<AllowlistEntry>
): RuleFinding[] {
  const forPage = entries.filter((entry) => entry.page === page);
  const remaining: RuleFinding[] = [];
  for (const finding of findings) {
    const left = finding.targets.filter((selector) => {
      const entry = forPage.find(
        (candidate) =>
          candidate.rule === finding.rule &&
          (candidate.target === undefined || candidate.target === selector)
      );
      if (entry) used.add(entry);
      return entry === undefined;
    });
    if (left.length > 0) remaining.push({ rule: finding.rule, targets: left });
  }
  return remaining;
}

/**
 * The entries for a page that covered nothing although their rule ran: an exception that no
 * longer happens must leave the file.
 */
export function staleEntries(
  entries: readonly AllowlistEntry[],
  page: string,
  rulesRun: ReadonlySet<string>,
  used: ReadonlySet<AllowlistEntry>
): AllowlistEntry[] {
  return entries.filter(
    (entry) =>
      entry.page === page && rulesRun.has(entry.rule) && !used.has(entry)
  );
}
