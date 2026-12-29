/**
 * The files the checks of ceremony pages read (ADR-020 §5 criterion 5): `size-budget.json`, the
 * size budget of each ceremony page; `flows/*.json`, the flows the no-JavaScript suite runs; and
 * the Interaction API's published contract, which names the CSRF member every form carries and
 * the operations a form may post to.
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

/** The contract's published step documents, one JSON Schema per step, beside the OpenAPI file. */
export const INTERACTION_STEPS_DIR = join(
  WORKSPACE_ROOT,
  'apps/docs-site/public/interaction/v1-rc.0/steps'
);

/** `<app>/<page>`: a registered page, whatever its states. */
const pageId = z
  .string()
  .regex(
    /^[a-z0-9]+(-[a-z0-9]+)*\/[a-z0-9]+(-[a-z0-9]+)*$/,
    'must be <app>/<page>'
  );

/** `<app>/<page>` or `<app>/<page>/<state>`: a registered page, or one state of it. */
const targetId = z
  .string()
  .regex(
    /^[a-z0-9]+(-[a-z0-9]+)*\/[a-z0-9]+(-[a-z0-9]+)*(\/[a-z0-9]+(-[a-z0-9]+)*)?$/,
    'must be <app>/<page> or <app>/<page>/<state>'
  );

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
    /**
     * By page, `<app>/<page>`: the budget holds for the page and for each of its states, save a
     * state with a budget of its own, `<app>/<page>/<state>`.
     */
    pages: z.record(targetId, budgetSchema),
  })
  .strict();

export type Budget = z.infer<typeof budgetSchema>;
export type Budgets = Readonly<Record<string, Budget>>;

export function parseBudgets(text: string): Budgets {
  const result = budgetFileSchema.safeParse(JSON.parse(text));
  if (!result.success)
    throw new Error(`size-budget.json: ${z.prettifyError(result.error)}`);
  return result.data.pages;
}

export function loadBudgets(file = BUDGET_FILE): Budgets {
  return parseBudgets(readFileSync(file, 'utf8'));
}

/**
 * The budget of a target: its state's own, else its page's; undefined when `size-budget.json`
 * has neither.
 */
export function budgetOf(
  budgets: Budgets,
  target: PageTarget
): Budget | undefined {
  return budgets[target.id] ?? budgets[`${target.app}/${target.page}`];
}

/**
 * What is wrong between the budgets and the registered pages: a ceremony page or state without a
 * budget, and a budget for a page or state that is not a registered ceremony one.
 */
export function budgetProblems(budgets: Budgets, pages: PagesFile): string[] {
  const targets = pages.apps.filter((app) => app.ceremony).flatMap(targetsOf);
  const known = new Set(
    targets.flatMap((target) => [target.id, `${target.app}/${target.page}`])
  );
  return [
    ...targets
      .filter((target) => budgetOf(budgets, target) === undefined)
      .map(
        (target) =>
          `the ceremony page ${target.id} has no budget in size-budget.json`
      ),
    ...Object.keys(budgets)
      .filter((id) => !known.has(id))
      .map(
        (id) =>
          `size-budget.json budgets ${id}, which is not a registered ceremony page or state`
      ),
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
    /^application\/(?:javascript|ecmascript|json|xml|manifest\+json)$/.test(
      type
    ) ||
    /\+(?:json|xml)$/.test(type)
  );
}

/**
 * The bytes of a response body as a compressing proxy sends it: gzip at level 9 when the type
 * compresses and that makes it smaller, else the body as it is. Headers are left out. This is how
 * the stack spike measured the password page the budgets start from (ADR-020 §6, "Spike result").
 */
export function transferBytesOf(
  body: Buffer,
  contentType: string | undefined
): number {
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
      fill: z
        .object({ label: z.string().min(1), value: z.string().max(1024) })
        .strict(),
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
          (expected) =>
            Object.values(expected).some((value) => value !== undefined),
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
      .refine(
        (steps) => steps[0] !== undefined && 'goto' in steps[0],
        'must start with goto'
      ),
  })
  .strict();

export type FlowStep = z.infer<typeof stepSchema>;

export interface Flow extends z.infer<typeof flowSchema> {
  /** The file's name without `.json`. */
  name: string;
}

export function parseFlow(text: string, name: string): Flow {
  const result = flowSchema.safeParse(JSON.parse(text));
  if (!result.success)
    throw new Error(`flows/${name}.json: ${z.prettifyError(result.error)}`);
  return { name, ...result.data };
}

/** Every flow in a directory, by file name; a name that is not kebab-case throws. */
export function loadFlows(dir = FLOWS_DIR): Flow[] {
  return readdirSync(dir)
    .filter((file) => file.endsWith('.json'))
    .sort()
    .map((file) => {
      const name = file.slice(0, -'.json'.length);
      if (!kebab.safeParse(name).success)
        throw new Error(`flows/${file}: name must be kebab-case`);
      return parseFlow(readFileSync(join(dir, file), 'utf8'), name);
    });
}

/**
 * What ties a flow to the registered pages: its page is a ceremony page that does not need
 * JavaScript, it starts there, and every page it opens is registered in that app, so a flow
 * reaches no page the other checks never see.
 */
export function flowProblems(
  flows: readonly Flow[],
  pages: PagesFile
): string[] {
  const problems: string[] = [];
  for (const flow of flows) {
    const where = `flows/${flow.name}.json`;
    const [project, id] = flow.page.split('/');
    const app = pages.apps.find((candidate) => candidate.project === project);
    const page = app?.pages.find((candidate) => candidate.id === id);
    if (!app || !page) {
      problems.push(
        `${where} is for ${flow.page}, which pages.json does not list`
      );
      continue;
    }
    if (!app.ceremony) {
      problems.push(
        `${where} is for ${flow.page}, which is not a ceremony page`
      );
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
        problems.push(
          `${where} starts at ${step.goto}, not at a path of ${flow.page}`
        );
      } else if (!registered.has(step.goto)) {
        problems.push(
          `${where} opens ${step.goto}, which pages.json does not register`
        );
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

export function ceremonyPlan(
  apps: readonly RegisteredApp[],
  flows: readonly Flow[]
): CeremonyPlan {
  const targets = apps.flatMap(targetsOf).filter((target) => target.ceremony);
  const projects = new Set(apps.map((app) => app.project));
  return {
    noJs: targets.filter((target) => target.requiresJsFor === undefined),
    skipped: targets.filter((target) => target.requiresJsFor !== undefined),
    size: targets,
    flows: flows.filter((flow) => projects.has(flow.page.split('/')[0] ?? '')),
  };
}

// --- The Interaction API's forms ----------------------------------------------------------------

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

interface ParameterObject {
  name?: string;
  in?: string;
  schema?: SchemaObject;
}

interface OperationObject {
  parameters?: ParameterObject[];
  requestBody?: { content?: Record<string, unknown> };
}

interface ContractDocument {
  paths?: Record<
    string,
    { parameters?: ParameterObject[]; post?: OperationObject }
  >;
  components?: { schemas?: Record<string, SchemaObject> };
}

/** The encoding a form without JavaScript posts, which the Interaction API takes. */
export const FORM_ENCODING = 'application/x-www-form-urlencoded';

/** An operation a form may post to. */
export interface FormAction {
  /** The path as the contract writes it: `/interaction/v1-rc.0/{interactionId}/answer`. */
  path: string;
  /** A pattern the path of a form's action must match whole, each parameter by its schema. */
  pattern: string;
}

/**
 * A form a ceremony page may post that answers no step: the start of a step on the auth server,
 * which the step's document in the contract names. There is no step yet, so it sends no CSRF
 * value: the auth server checks that the post comes from the realm origin instead.
 */
export interface FormStart {
  /** The step whose document names the start, by its short name: `admin_enrolment`. */
  step: string;
  /** The path the form posts to, whole: no query. */
  path: string;
  /** The one member the form sends, from a hidden input. */
  member: string;
}

/**
 * The starts a form may post to: the admin enrolment's (#621), which the page its link opens
 * posts with the token (#622).
 */
export const FORM_STARTS: readonly FormStart[] = [
  { step: 'admin_enrolment', path: '/auth/admin-enrolment', member: 'token' },
];

/** What the Interaction API's contract asks of a ceremony page's form. */
export interface FormContract {
  /** The CSRF member each form carries. */
  csrf: CsrfField;
  /** Where a form may post: the operations that take a form post (ADR-019 Decision 6). */
  actions: FormAction[];
  /** The starts a form may post to instead, with their one member and no CSRF value. */
  starts: FormStart[];
}

/**
 * The CSRF member as the contract defines it: the one member of the step read (`Interaction`)
 * whose schema is `Csrf`, the value a page embeds in each form. Throws when the document does
 * not define exactly one.
 */
export function csrfFieldOf(contract: unknown): CsrfField {
  const schemas = (
    contract as { components?: { schemas?: Record<string, SchemaObject> } }
  ).components?.schemas;
  const members = Object.entries(
    schemas?.['Interaction']?.properties ?? {}
  ).filter(([, schema]) => schema.$ref === '#/components/schemas/Csrf');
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

const escapeRegExp = (text: string) =>
  text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * The operations a form may post to, as the contract defines them: every POST whose request body
 * the API takes URL-encoded, which today are the answer and the cancel of a step. Each path
 * parameter becomes its schema's pattern, so `{interactionId}` matches an interaction id and
 * nothing else. Throws when there is none, or a parameter has no anchored pattern.
 */
export function formActionsOf(contract: unknown): FormAction[] {
  const document = contract as ContractDocument;
  const schemas = document.components?.schemas ?? {};
  const actions = Object.entries(document.paths ?? {}).flatMap(
    ([path, item]) => {
      const post = item.post;
      if (post?.requestBody?.content?.[FORM_ENCODING] === undefined) return [];
      const parameters = [
        ...(item.parameters ?? []),
        ...(post.parameters ?? []),
      ];
      const pattern = path
        .split(/(\{[^}]+\})/)
        .map((part) => {
          const name = /^\{([^}]+)\}$/.exec(part)?.[1];
          if (name === undefined) return escapeRegExp(part);
          const schema = parameters.find(
            (parameter) => parameter.in === 'path' && parameter.name === name
          )?.schema;
          const resolved = schema?.$ref?.startsWith('#/components/schemas/')
            ? schemas[schema.$ref.slice('#/components/schemas/'.length)]
            : schema;
          const own = resolved?.pattern;
          if (own === undefined || !own.startsWith('^') || !own.endsWith('$')) {
            throw new Error(
              `the Interaction API contract gives {${name}} of POST ${path} no anchored pattern`
            );
          }
          return `(?:${own.slice(1, -1)})`;
        })
        .join('');
      return [{ path, pattern: `^${pattern}$` }];
    }
  );
  if (actions.length === 0) {
    throw new Error(
      `the Interaction API contract has no POST operation that takes ${FORM_ENCODING}`
    );
  }
  return actions;
}

/**
 * The starts of {@link FORM_STARTS} as the contract names them: each step document, by the step's
 * short name, must say that a form posts the start's one member to `POST <path>`. Throws when one
 * does not, so a start the contract moved or dropped fails the checks instead of being allowed.
 */
export function formStartsOf(
  stepDocuments: Readonly<Record<string, unknown>>
): FormStart[] {
  return FORM_STARTS.map((start) => {
    const document = stepDocuments[start.step] as
      | { description?: unknown }
      | undefined;
    const description =
      typeof document?.description === 'string' ? document.description : '';
    if (
      !description.includes(`\`POST ${start.path}\``) ||
      !description.includes(`the one member \`${start.member}\``)
    ) {
      throw new Error(
        `the contract's ${start.step} step does not name its start: a form that posts the one ` +
          `member \`${start.member}\` to \`POST ${start.path}\``
      );
    }
    return start;
  });
}

/**
 * What the contract asks of a form: its CSRF member, the operations it may post to, and the
 * starts the step documents name (none without them).
 */
export function formContractOf(
  contract: unknown,
  stepDocuments: Readonly<Record<string, unknown>> = {}
): FormContract {
  return {
    csrf: csrfFieldOf(contract),
    actions: formActionsOf(contract),
    starts:
      Object.keys(stepDocuments).length === 0
        ? []
        : formStartsOf(stepDocuments),
  };
}

export function loadFormContract(
  file = INTERACTION_CONTRACT_FILE,
  stepsDir = INTERACTION_STEPS_DIR
): FormContract {
  const steps = Object.fromEntries(
    FORM_STARTS.map((start) => [
      start.step,
      JSON.parse(
        readFileSync(join(stepsDir, `${start.step}.json`), 'utf8')
      ) as unknown,
    ])
  );
  return formContractOf(JSON.parse(readFileSync(file, 'utf8')), steps);
}
