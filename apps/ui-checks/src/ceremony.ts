/**
 * The files the checks of ceremony pages read (ADR-020 §5 criterion 5): `size-budget.json`, the
 * size budget of each ceremony page; `flows/*.json`, the flows the no-JavaScript suite runs; and
 * the Interaction API's published contract, which names the CSRF member every form carries.
 * Pure: no browser and no Playwright, so the unit tests and the suites share it.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';

import { z } from 'zod';

import {
  kebab,
  type PagesFile,
  type PageTarget,
  type RegisteredApp,
  sitePath,
  targetsOf,
  UI_CHECKS_ROOT,
  WORKSPACE_ROOT,
} from './registry.js';

export const BUDGET_FILE = join(UI_CHECKS_ROOT, 'size-budget.json');
export const FLOWS_DIR = join(UI_CHECKS_ROOT, 'flows');

/**
 * The Interaction API's contract as the docs site publishes it, the same document the auth
 * server serves at `/interaction/v1-rc.0/openapi.json` (a stable surface, `stable-surface/`).
 * A new contract version moves it, and the unit test that finds one version only says so.
 */
export const INTERACTION_CONTRACT_FILE = join(
  WORKSPACE_ROOT,
  'apps/docs-site/public/interaction/v1-rc.0/openapi.json'
);

/** `<app>/<page>`: a registered page, whatever its states. */
const pageId = z
  .string()
  .regex(/^[a-z0-9]+(-[a-z0-9]+)*\/[a-z0-9]+(-[a-z0-9]+)*$/, 'must be <app>/<page>');

// --- Size budgets -------------------------------------------------------------------------------

const budgetSchema = z
  .object({
    /** The bytes of every response the page loads, as a compressing proxy sends them. */
    transferBytes: z.number().int().positive(),
    /** Of those, the bytes of script. */
    scriptBytes: z.number().int().nonnegative(),
    /** How many requests the page makes, its own document included. */
    requests: z.number().int().positive(),
  })
  .strict()
  .refine((budget) => budget.scriptBytes <= budget.transferBytes, {
    message: 'scriptBytes cannot exceed transferBytes',
    path: ['scriptBytes'],
  });

const budgetFileSchema = z
  .object({
    /** By page, `<app>/<page>`: the budget holds for the page and for each of its states. */
    pages: z.record(pageId, budgetSchema),
  })
  .strict();

export type Budget = z.infer<typeof budgetSchema>;
export type Budgets = Readonly<Record<string, Budget>>;

export function parseBudgets(text: string): Budgets {
  const result = budgetFileSchema.safeParse(JSON.parse(text));
  if (!result.success) throw new Error(`size-budget.json: ${z.prettifyError(result.error)}`);
  return result.data.pages;
}

export function loadBudgets(file = BUDGET_FILE): Budgets {
  return parseBudgets(readFileSync(file, 'utf8'));
}

/** The budget of a target's page, or undefined when `size-budget.json` has none. */
export function budgetOf(budgets: Budgets, target: PageTarget): Budget | undefined {
  return budgets[`${target.app}/${target.page}`];
}

/**
 * What is wrong between the budgets and the registered pages: a ceremony page without a budget,
 * and a budget for a page that is not a registered ceremony page.
 */
export function budgetProblems(budgets: Budgets, pages: PagesFile): string[] {
  const ceremony = new Set(
    pages.apps
      .filter((app) => app.ceremony)
      .flatMap((app) => app.pages.map((page) => `${app.project}/${page.id}`))
  );
  return [
    ...[...ceremony]
      .filter((id) => budgets[id] === undefined)
      .map((id) => `the ceremony page ${id} has no budget in size-budget.json`),
    ...Object.keys(budgets)
      .filter((id) => !ceremony.has(id))
      .map((id) => `size-budget.json budgets ${id}, which is not a registered ceremony page`),
  ];
}

/** What a page loaded: its requests, and their bytes as a compressing proxy sends them. */
export interface Measurement {
  transferBytes: number;
  scriptBytes: number;
  requests: number;
}

const bytes = (count: number) => `${count.toLocaleString('en-US')} bytes`;

/**
 * One line per number over its budget, each naming the page, what was measured and the budget.
 */
export function overBudget(
  page: string,
  measured: Measurement,
  budget: Budget,
  file = 'size-budget.json'
): string[] {
  const problems: string[] = [];
  if (measured.transferBytes > budget.transferBytes) {
    problems.push(
      `${page} transfers ${bytes(measured.transferBytes)}, over its budget of ` +
        `${bytes(budget.transferBytes)} in ${file}`
    );
  }
  if (measured.scriptBytes > budget.scriptBytes) {
    problems.push(
      `${page} transfers ${bytes(measured.scriptBytes)} of script, over its budget of ` +
        `${bytes(budget.scriptBytes)} in ${file}`
    );
  }
  if (measured.requests > budget.requests) {
    problems.push(
      `${page} makes ${measured.requests} requests, over its budget of ${budget.requests} in ${file}`
    );
  }
  return problems;
}

/**
 * Whether a compressing proxy compresses a response of this type: text, script, JSON, XML and
 * SVG. A font or a raster image is compressed already, and goes as it is.
 */
export function compressible(contentType: string | undefined): boolean {
  const type = (contentType ?? '').split(';')[0]?.trim().toLowerCase() ?? '';
  return (
    type.startsWith('text/') ||
    /^application\/(?:javascript|ecmascript|json|xml|manifest\+json)$/.test(type) ||
    /\+(?:json|xml)$/.test(type)
  );
}

/**
 * The bytes of a response body as a compressing proxy sends it: gzip at level 9 when the type
 * compresses and that makes it smaller, else the body as it is. Headers are left out. This is how
 * the stack spike measured the password page the budgets start from (ADR-020 §6, "Spike result").
 */
export function transferBytesOf(body: Buffer, contentType: string | undefined): number {
  if (body.length === 0 || !compressible(contentType)) return body.length;
  return Math.min(body.length, gzipSync(body, { level: 9 }).length);
}

// --- Flows --------------------------------------------------------------------------------------

const stepSchema = z.union([
  /** Open a path of the page's app. */
  z.object({ goto: sitePath }).strict(),
  /** Type a value into the field with this label. */
  z
    .object({
      fill: z.object({ label: z.string().min(1), value: z.string().max(1024) }).strict(),
    })
    .strict(),
  /** Press the submit button with this name, and wait for the page the form leads to. */
  z.object({ submit: z.string().min(1) }).strict(),
  /** What the page now shows: its path (and query, if given), a heading, a text. */
  z
    .object({
      expect: z
        .object({
          url: sitePath.optional(),
          heading: z.string().min(1).optional(),
          text: z.string().min(1).optional(),
        })
        .strict()
        .refine(
          (expected) => Object.values(expected).some((value) => value !== undefined),
          'expects nothing: give url, heading or text'
        ),
    })
    .strict(),
]);

const flowSchema = z
  .object({
    /** The page the flow is for, `<app>/<page>`: its first step opens it. */
    page: pageId,
    description: z.string().min(1),
    steps: z
      .array(stepSchema)
      .min(1)
      .refine((steps) => steps[0] !== undefined && 'goto' in steps[0], 'must start with goto'),
  })
  .strict();

export type FlowStep = z.infer<typeof stepSchema>;

export interface Flow extends z.infer<typeof flowSchema> {
  /** The file's name without `.json`. */
  name: string;
}

export function parseFlow(text: string, name: string): Flow {
  const result = flowSchema.safeParse(JSON.parse(text));
  if (!result.success) throw new Error(`flows/${name}.json: ${z.prettifyError(result.error)}`);
  return { name, ...result.data };
}

/** Every flow in a directory, by file name; a name that is not kebab-case throws. */
export function loadFlows(dir = FLOWS_DIR): Flow[] {
  return readdirSync(dir)
    .filter((file) => file.endsWith('.json'))
    .sort()
    .map((file) => {
      const name = file.slice(0, -'.json'.length);
      if (!kebab.safeParse(name).success) throw new Error(`flows/${file}: name must be kebab-case`);
      return parseFlow(readFileSync(join(dir, file), 'utf8'), name);
    });
}

/**
 * What ties a flow to the registered pages: its page is a ceremony page that does not need
 * JavaScript, it starts there, and every page it opens is registered in that app, so a flow
 * reaches no page the other checks never see.
 */
export function flowProblems(flows: readonly Flow[], pages: PagesFile): string[] {
  const problems: string[] = [];
  for (const flow of flows) {
    const where = `flows/${flow.name}.json`;
    const [project, id] = flow.page.split('/');
    const app = pages.apps.find((candidate) => candidate.project === project);
    const page = app?.pages.find((candidate) => candidate.id === id);
    if (!app || !page) {
      problems.push(`${where} is for ${flow.page}, which pages.json does not list`);
      continue;
    }
    if (!app.ceremony) {
      problems.push(`${where} is for ${flow.page}, which is not a ceremony page`);
    }
    if (page.requiresJs) {
      problems.push(
        `${where} is for ${flow.page}, which needs JavaScript (requiresJs): it gets no flow`
      );
    }
    const own = new Set([page.path, ...page.states.map((state) => state.path)]);
    const registered = new Set(targetsOf(app).map((target) => target.path));
    flow.steps.forEach((step, index) => {
      if (!('goto' in step)) return;
      if (index === 0 && !own.has(step.goto)) {
        problems.push(`${where} starts at ${step.goto}, not at a path of ${flow.page}`);
      } else if (!registered.has(step.goto)) {
        problems.push(`${where} opens ${step.goto}, which pages.json does not register`);
      }
    });
  }
  return problems;
}

// --- What runs where ----------------------------------------------------------------------------

/** The ceremony checks a run makes, for the apps it checks. */
export interface CeremonyPlan {
  /** Opened with JavaScript off: every ceremony page and state that does not need it. */
  noJs: PageTarget[];
  /** Ceremony pages that need JavaScript (`requiresJs`): no no-JavaScript check. */
  skipped: PageTarget[];
  /** Measured against their budget: every ceremony page and state, `requiresJs` or not. */
  size: PageTarget[];
  /** The flows of those apps' pages, run with JavaScript off. */
  flows: Flow[];
}

export function ceremonyPlan(apps: readonly RegisteredApp[], flows: readonly Flow[]): CeremonyPlan {
  const targets = apps.flatMap(targetsOf).filter((target) => target.ceremony);
  const projects = new Set(apps.map((app) => app.project));
  return {
    noJs: targets.filter((target) => target.requiresJsFor === undefined),
    skipped: targets.filter((target) => target.requiresJsFor !== undefined),
    size: targets,
    flows: flows.filter((flow) => projects.has(flow.page.split('/')[0] ?? '')),
  };
}

// --- The Interaction API's CSRF member ----------------------------------------------------------

/** The CSRF member of an answer, as the Interaction API's contract names and shapes it. */
export interface CsrfField {
  /** The member's name, the `name` of a form's input: `csrf` today. */
  name: string;
  /** The pattern of its value (`components.schemas.Csrf.pattern`). */
  pattern: string;
}

interface SchemaObject {
  $ref?: string;
  pattern?: string;
  properties?: Record<string, SchemaObject>;
}

/**
 * The CSRF member as the contract defines it: the one member of the step read (`Interaction`)
 * whose schema is `Csrf`, the value a page embeds in each form. Throws when the document does
 * not define exactly one.
 */
export function csrfFieldOf(contract: unknown): CsrfField {
  const schemas = (contract as { components?: { schemas?: Record<string, SchemaObject> } })
    .components?.schemas;
  const members = Object.entries(schemas?.['Interaction']?.properties ?? {}).filter(
    ([, schema]) => schema.$ref === '#/components/schemas/Csrf'
  );
  const pattern = schemas?.['Csrf']?.pattern;
  const name = members.length === 1 ? members[0]?.[0] : undefined;
  if (name === undefined || pattern === undefined) {
    throw new Error(
      'the Interaction API contract does not name one CSRF member of the step read ' +
        '(components.schemas.Interaction, a member whose schema is Csrf, with a pattern)'
    );
  }
  return { name, pattern };
}

export function loadCsrfField(file = INTERACTION_CONTRACT_FILE): CsrfField {
  return csrfFieldOf(JSON.parse(readFileSync(file, 'utf8')));
}
