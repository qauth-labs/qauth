/**
 * What a ceremony page holds and asks for, read in the browser (ADR-020 §5 criterion 5,
 * ADR-019 Decisions 5 and 6): its forms, the inline code a nonce-less `script-src 'self'`
 * refuses, and the requests it makes to another origin or the places it sends the browser. The
 * functions that run in the page are
 * self-contained, as `page.evaluate` sends them; the judging is plain functions of what they read,
 * so the unit tests cover it without a browser.
 */
import type { Page, Request } from '@playwright/test';

import {
  FORM_ENCODING,
  type FormContract,
  type FormStart,
} from './ceremony.js';

// --- Forms --------------------------------------------------------------------------------------

/** A submit button that overrides its form's action, method or encoding. */
export interface SubmitterFacts {
  /** `<button> "Sign in"`. */
  label: string;
  formaction: string | null;
  /** `formaction` resolved against the document's base URL, or null when it does not parse. */
  resolvedFormaction: string | null;
  formmethod: string | null;
  formenctype: string | null;
}

/** One form as the page holds it. */
export interface FormFacts {
  /** The attributes as written, null when absent. */
  action: string | null;
  /** `action` resolved against the document's base URL, or null when it does not parse. */
  resolvedAction: string | null;
  method: string | null;
  enctype: string | null;
  /** Every input of the form (its `form` owner, wherever it sits) named as the CSRF member. */
  csrfInputs: { type: string; value: string; disabled: boolean }[];
  /** Every named control of the form, the members it may send: judged on a start's form. */
  members?: { name: string; type: string; disabled: boolean }[];
  submitters: SubmitterFacts[];
}

/**
 * Reads every form of a document. Runs in the page; `csrfName` is the CSRF member's name. With
 * `html`, reads that markup parsed as a browser with scripting off parses it, so a form in a
 * `<noscript>` is read too; else the live document. Attributes are read with `getAttribute` and
 * controls are matched by their `form` owner, so an input named `action` or `elements` cannot
 * hide what the form says.
 */
export function readForms({
  csrfName,
  html,
}: {
  csrfName: string;
  html: string | null;
}): FormFacts[] {
  const scope =
    html === null
      ? document
      : new DOMParser().parseFromString(html, 'text/html');
  const resolve = (value: string | null): string | null => {
    if (value === null) return null;
    try {
      return new URL(value, scope.baseURI).href;
    } catch {
      return null;
    }
  };
  const controls = Array.from(scope.querySelectorAll('input, button')) as Array<
    HTMLInputElement | HTMLButtonElement
  >;
  return Array.from(scope.querySelectorAll('form')).map((form) => {
    const own = controls.filter((control) => control.form === form);
    return {
      action: form.getAttribute('action'),
      resolvedAction: resolve(form.getAttribute('action')),
      method: form.getAttribute('method'),
      enctype: form.getAttribute('enctype'),
      csrfInputs: own
        .filter(
          (control): control is HTMLInputElement =>
            control instanceof HTMLInputElement && control.name === csrfName
        )
        .map((input) => ({
          type: input.type,
          value: input.value,
          disabled: input.matches(':disabled'),
        })),
      members: own
        .filter((control) => control.name !== '')
        .map((control) => ({
          name: control.name,
          type: control.type,
          disabled: control.matches(':disabled'),
        })),
      submitters: own
        .filter(
          (control) =>
            (control.type === 'submit' || control.type === 'image') &&
            ['formaction', 'formmethod', 'formenctype'].some((name) =>
              control.hasAttribute(name)
            )
        )
        .map((control) => {
          const text = (
            control.textContent ||
            control.getAttribute('value') ||
            ''
          )
            .replace(/\s+/g, ' ')
            .trim()
            .slice(0, 40);
          return {
            label: `<${control.localName}>${text ? ` "${text}"` : ''}`,
            formaction: control.getAttribute('formaction'),
            resolvedFormaction: resolve(control.getAttribute('formaction')),
            formmethod: control.getAttribute('formmethod'),
            formenctype: control.getAttribute('formenctype'),
          };
        }),
    };
  });
}

/**
 * What keeps a form from answering its step without JavaScript: it must post, URL-encoded, to
 * an operation of the Interaction API that takes a form post (the step's answer or its cancel),
 * on the page's origin, with exactly one hidden CSRF input whose value has the contract's shape.
 * A CSRF value is never put in a URL, so a form that would send it with GET fails too. A form
 * that posts to a start the contract names (`FormStart`, #622) sends its one hidden member and
 * nothing else, and no CSRF value: it answers no step.
 */
export function formProblems(
  forms: readonly FormFacts[],
  origin: string,
  contract: FormContract
): string[] {
  const { csrf } = contract;
  const pattern = new RegExp(csrf.pattern);
  const actions = contract.actions.map((action) => new RegExp(action.pattern));
  const operations = contract.actions.map((action) => action.path).join(', ');
  /** The start a form posts to (`FormStart`), on the page's origin; undefined for any other. */
  const startOf = (resolved: string | null): FormStart | undefined => {
    if (resolved === null) return undefined;
    const url = new URL(resolved);
    if (url.origin !== origin || url.search !== '' || url.hash !== '')
      return undefined;
    return contract.starts.find((start) => start.path === url.pathname);
  };
  /** Why a form (or, `how`, a button) may not post to `resolved`; undefined when it may. */
  const target = (
    written: string,
    resolved: string | null,
    how = ''
  ): string | undefined => {
    const url = resolved === null ? null : new URL(resolved);
    if (url === null || url.origin !== origin) {
      return `posts to ${resolved ?? written}${how}, off ${origin}`;
    }
    const path = `${url.pathname}${url.search}`;
    if (!actions.some((action) => action.test(path))) {
      return `posts to ${path}${how}, which is no operation of the Interaction API a form answers (${operations})`;
    }
    return undefined;
  };
  const problems: string[] = [];
  forms.forEach((form, index) => {
    const name = `form ${index + 1}${form.action ? ` (action "${form.action}")` : ''}`;
    const start =
      form.action === null || form.action.trim() === ''
        ? undefined
        : startOf(form.resolvedAction);
    if (form.action === null || form.action.trim() === '') {
      problems.push(
        `${name} has no action: without JavaScript it posts to the page itself`
      );
    } else if (start === undefined) {
      const wrong = target(form.action, form.resolvedAction);
      if (wrong !== undefined) problems.push(`${name} ${wrong}`);
    }
    if (form.method === null || form.method.trim() === '') {
      problems.push(
        `${name} has no method: without one it sends a GET, its CSRF value in the URL`
      );
    } else if (form.method.toLowerCase() !== 'post') {
      // A keyword is matched whole: " post " is no method, and the browser sends a GET.
      problems.push(
        `${name} has method "${form.method}": an answer is a POST, and a CSRF value never goes in a URL`
      );
    }
    if (
      form.enctype !== null &&
      form.enctype.trim().toLowerCase() !== FORM_ENCODING
    ) {
      problems.push(
        `${name} has enctype "${form.enctype}": the Interaction API takes ${FORM_ENCODING}`
      );
    }
    if (start !== undefined) {
      // A start answers no step: its one hidden member and nothing else, no CSRF value.
      const members = (form.members ?? []).filter((member) => !member.disabled);
      if (
        members.length !== 1 ||
        members[0]?.name !== start.member ||
        members[0]?.type !== 'hidden'
      ) {
        problems.push(
          `${name} posts to ${start.path}, the ${start.step} step's start, which takes one hidden ` +
            `member "${start.member}" and nothing else; it sends ` +
            (members
              .map((member) => `"${member.name}" (${member.type})`)
              .join(', ') || 'nothing')
        );
      }
    }
    const csrfInputs =
      start === undefined
        ? form.csrfInputs.filter((input) => !input.disabled)
        : [];
    if (start === undefined && form.csrfInputs.length > csrfInputs.length) {
      problems.push(
        `${name}: its "${csrf.name}" input is disabled, so the form does not send it`
      );
    }
    if (start === undefined && csrfInputs.length === 0) {
      problems.push(
        `${name} carries no "${csrf.name}" input: the step's CSRF value, under the name the ` +
          'Interaction API gives it'
      );
    } else if (csrfInputs.length > 1) {
      problems.push(
        `${name} carries ${csrfInputs.length} "${csrf.name}" inputs: a form post repeats no member`
      );
    }
    for (const input of csrfInputs) {
      if (input.type !== 'hidden') {
        problems.push(
          `${name}: its "${csrf.name}" input is of type "${input.type}", not hidden`
        );
      }
      if (!pattern.test(input.value)) {
        problems.push(
          `${name}: its "${csrf.name}" value is not a CSRF value of the contract (${csrf.pattern})`
        );
      }
    }
    for (const submitter of form.submitters) {
      const button = `${name}, button ${submitter.label}`;
      const wrong =
        submitter.formaction === null
          ? undefined
          : target(
              submitter.formaction,
              submitter.resolvedFormaction,
              ' (formaction)'
            );
      if (wrong !== undefined) problems.push(`${button}, ${wrong}`);
      if (
        submitter.formmethod !== null &&
        submitter.formmethod.toLowerCase() !== 'post'
      ) {
        problems.push(
          `${button}, has formmethod "${submitter.formmethod}": an answer is a POST`
        );
      }
      if (
        submitter.formenctype !== null &&
        submitter.formenctype.trim().toLowerCase() !== FORM_ENCODING
      ) {
        problems.push(
          `${button}, has formenctype "${submitter.formenctype}": the Interaction API takes ${FORM_ENCODING}`
        );
      }
    }
  });
  return problems;
}

/**
 * Reads the page's forms and judges them; one line per problem. With `html`, the forms of that
 * markup (the HTML the server sent), else those of the live document.
 */
export async function checkForms(
  page: Page,
  origin: string,
  contract: FormContract,
  html: string | null = null
): Promise<string[]> {
  return formProblems(
    await page.evaluate(readForms, { csrfName: contract.csrf.name, html }),
    origin,
    contract
  );
}

// --- Inline code --------------------------------------------------------------------------------

/**
 * The inline code in a document that `script-src 'self'` with no nonce refuses (ADR-019
 * Decision 5): a `<script>` with code in it, a `<script src>` that is not a file (`data:`,
 * `blob:`, `javascript:`), an event-handler attribute and a `javascript:` URL. A `<script>` whose
 * type is a data block (`application/json`, …) is not script: no browser runs it. Runs in the
 * page: with `html`, on that markup parsed as the browser parses it, else on the live document;
 * templates and shadow roots are read too. One line per finding.
 */
export function readInlineCode(html: string | null): string[] {
  const runs = new Set([
    '',
    'module',
    'importmap',
    'speculationrules',
    'application/ecmascript',
    'application/javascript',
    'application/x-ecmascript',
    'application/x-javascript',
    'text/ecmascript',
    'text/javascript',
    'text/javascript1.0',
    'text/javascript1.1',
    'text/javascript1.2',
    'text/javascript1.3',
    'text/javascript1.4',
    'text/javascript1.5',
    'text/jscript',
    'text/livescript',
    'text/x-ecmascript',
    'text/x-javascript',
  ]);
  const urlAttributes = new Set([
    'href',
    'src',
    'action',
    'formaction',
    'data',
    'xlink:href',
  ]);
  const snippet = (text: string) =>
    JSON.stringify(text.replace(/\s+/g, ' ').trim().slice(0, 60));
  const found: string[] = [];
  const visit = (scope: ParentNode) => {
    for (const element of Array.from(scope.querySelectorAll('*'))) {
      const tag = element.localName;
      for (const attribute of Array.from(element.attributes)) {
        const name = attribute.name.toLowerCase();
        if (name.startsWith('on')) {
          found.push(
            `an event handler, <${tag} ${name}=${snippet(attribute.value)}>`
          );
        } else if (
          urlAttributes.has(name) &&
          /^\s*javascript:/i.test(attribute.value)
        ) {
          found.push(
            `a javascript: URL, <${tag} ${name}=${snippet(attribute.value)}>`
          );
        }
      }
      if (tag === 'script') {
        const type = (element.getAttribute('type') ?? '').trim().toLowerCase();
        const src = element.getAttribute('src');
        if (runs.has(type)) {
          if (src === null) {
            found.push(
              `an inline <script>: ${snippet(element.textContent ?? '')}`
            );
          } else if (/^\s*(?:data|blob|javascript):/i.test(src)) {
            found.push(`a <script src> that is no file: ${snippet(src)}`);
          }
        }
      }
      if (tag === 'template') visit((element as HTMLTemplateElement).content);
      if (element.shadowRoot) visit(element.shadowRoot);
    }
  };
  visit(
    html === null
      ? document
      : new DOMParser().parseFromString(html, 'text/html')
  );
  return found;
}

// --- What a page shows ------------------------------------------------------------------------

/**
 * What a ceremony page must never show (#708, ADR-020 §3): detail an attacker could use. Each is a
 * pattern of the text the page shows, and what it is. A pattern is narrow on purpose: SQL only in
 * capitals, an error only by its class name and colon, a stack frame only with a file and line.
 */
const LEAKS: readonly (readonly [RegExp, string])[] = [
  [
    /\bat (?:async )?(?:[\w$.<>[\]]+ )?\(?(?:file:\/\/|node:|\/|[A-Za-z]:\\)[^\s()]*:\d+:\d+\)?/,
    'a stack frame',
  ],
  [/\b(?:[A-Z][A-Za-z]*)?(?:Error|Exception): \S/, "an error's raw message"],
  [
    /\b(?:SELECT\b[^\n]{0,200}?\bFROM|INSERT INTO|DELETE FROM|UPDATE \S+ SET|DROP TABLE)\b/,
    'SQL',
  ],
  [
    /\b(?:violates (?:unique|foreign key|not-null|check) constraint|duplicate key value|relation "[^"]*" does not exist)/,
    'a database error',
  ],
  [/\bclient_secret\b/i, 'a client secret'],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'a private key'],
  [/\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]*/, 'a token (a JWT)'],
];

/**
 * What `text`, the text a page shows, holds that no ceremony page may show: a stack frame, an
 * error's raw message, SQL, a database error, a client secret, a private key or a token. One line
 * per kind found, with what matched.
 */
export function leakProblems(text: string): string[] {
  const snippet = (match: string) =>
    JSON.stringify(match.replace(/\s+/g, ' ').trim().slice(0, 60));
  return LEAKS.flatMap(([pattern, what]) => {
    const match = pattern.exec(text);
    return match === null ? [] : [`shows ${what}: ${snippet(match[0])}`];
  });
}

// --- Requests -----------------------------------------------------------------------------------

/** A request as the origin check needs it. */
export interface RequestFacts {
  url: string;
  /** The main frame's own navigation: the page itself, or where a form or a redirect leads. */
  pageNavigation: boolean;
}

/**
 * The requests that leave `origin`: anything a page loads or a frame opens from elsewhere, and
 * every place the main frame is sent to off the origin (a redirect, a refresh, a script setting
 * `location`), unless `leaves`: after a form's answer the browser may go to the client. One line
 * per distinct URL.
 *
 * A `data:` URL is no request, and the browser reports none: a `data:` image or font is allowed
 * (`img-src` and `font-src` of the proxy's policy) and counted in the file that holds it, and a
 * `data:` script is inline code (`readInlineCode`).
 */
export function foreignRequests(
  requests: readonly RequestFacts[],
  origin: string,
  leaves = false
): string[] {
  const loads = new Set<string>();
  const navigations = new Set<string>();
  for (const request of requests) {
    let requestOrigin = 'null';
    try {
      requestOrigin = new URL(request.url).origin;
    } catch {
      // An unparsable URL is not the page's origin.
    }
    if (requestOrigin === origin) continue;
    if (!request.pageNavigation) loads.add(request.url);
    else if (!leaves) navigations.add(request.url);
  }
  return [
    ...[...navigations].map(
      (url) =>
        `sends the browser to ${url.slice(0, 200)}, off ${origin}: a ceremony page leaves only on an answer`
    ),
    ...[...loads].map((url) => `requests ${url.slice(0, 200)}, off ${origin}`),
  ];
}

/** Every request a page makes, in order, from the moment it is attached. */
export class RequestLog {
  readonly requests: Request[] = [];
  private readonly page: Page;

  constructor(page: Page) {
    this.page = page;
    page.on('request', (request) => this.requests.push(request));
  }

  /** How many requests so far: pass it to `since` to read the ones after it. */
  get count(): number {
    return this.requests.length;
  }

  /** The requests after the first `from`, as `foreignRequests` reads them. */
  since(from: number): RequestFacts[] {
    return this.requests
      .slice(from)
      .map((request) => factsOf(request, this.page));
  }

  /**
   * The status the page now shown answered with: that of the main frame's last navigation after
   * the first `from` requests, the end of any redirect. Undefined when there was none.
   */
  async statusSince(from: number): Promise<number | undefined> {
    const navigation = this.requests
      .slice(from)
      .filter((request) => factsOf(request, this.page).pageNavigation)
      .at(-1);
    return (await navigation?.response())?.status();
  }
}

/** A request as `foreignRequests` reads it. */
export function factsOf(request: Request, page: Page): RequestFacts {
  let frame: unknown;
  try {
    frame = request.frame();
  } catch {
    // A service worker's request has no frame.
  }
  return {
    url: request.url(),
    pageNavigation: request.isNavigationRequest() && frame === page.mainFrame(),
  };
}
