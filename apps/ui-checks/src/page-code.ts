/**
 * What a ceremony page holds and asks for, read in the browser (ADR-020 §5 criterion 5,
 * ADR-019 Decisions 5 and 6): its forms, the inline code a nonce-less `script-src 'self'`
 * refuses, and the requests it makes to another origin. The functions that run in the page are
 * self-contained, as `page.evaluate` sends them; the judging is plain functions of what they read,
 * so the unit tests cover it without a browser.
 */
import type { Page, Request } from '@playwright/test';

import type { CsrfField } from './ceremony.js';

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
  submitters: SubmitterFacts[];
}

/**
 * Reads every form of the document. Runs in the page; `csrfName` is the CSRF member's name.
 * Attributes are read with `getAttribute` and controls are matched by their `form` owner, so an
 * input named `action` or `elements` cannot hide what the form says.
 */
export function readForms(csrfName: string): FormFacts[] {
  const resolve = (value: string | null): string | null => {
    if (value === null) return null;
    try {
      return new URL(value, document.baseURI).href;
    } catch {
      return null;
    }
  };
  const controls = Array.from(document.querySelectorAll('input, button')) as Array<
    HTMLInputElement | HTMLButtonElement
  >;
  return Array.from(document.querySelectorAll('form')).map((form) => {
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
      submitters: own
        .filter(
          (control) =>
            (control.type === 'submit' || control.type === 'image') &&
            ['formaction', 'formmethod', 'formenctype'].some((name) => control.hasAttribute(name))
        )
        .map((control) => {
          const text = (control.textContent || control.getAttribute('value') || '')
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

/** The encodings the Interaction API takes from a form post (its contract's request bodies). */
const FORM_ENCODING = 'application/x-www-form-urlencoded';

/**
 * What keeps a form from answering its step without JavaScript: it must post, to the page's
 * origin, URL-encoded, with exactly one hidden CSRF input whose value has the contract's shape.
 * A CSRF value is never put in a URL, so a form that would send it with GET fails too.
 */
export function formProblems(
  forms: readonly FormFacts[],
  origin: string,
  csrf: CsrfField
): string[] {
  const pattern = new RegExp(csrf.pattern);
  const problems: string[] = [];
  forms.forEach((form, index) => {
    const name = `form ${index + 1}${form.action ? ` (action "${form.action}")` : ''}`;
    if (form.action === null || form.action.trim() === '') {
      problems.push(`${name} has no action: without JavaScript it posts to the page itself`);
    } else if (form.resolvedAction === null || new URL(form.resolvedAction).origin !== origin) {
      problems.push(`${name} posts to ${form.resolvedAction ?? form.action}, off ${origin}`);
    }
    if (form.method === null || form.method.trim() === '') {
      problems.push(`${name} has no method: without one it sends a GET, its CSRF value in the URL`);
    } else if (form.method.trim().toLowerCase() !== 'post') {
      problems.push(
        `${name} has method "${form.method}": an answer is a POST, and a CSRF value never goes in a URL`
      );
    }
    if (form.enctype !== null && form.enctype.trim().toLowerCase() !== FORM_ENCODING) {
      problems.push(
        `${name} has enctype "${form.enctype}": the Interaction API takes ${FORM_ENCODING}`
      );
    }
    const csrfInputs = form.csrfInputs.filter((input) => !input.disabled);
    if (form.csrfInputs.length > csrfInputs.length) {
      problems.push(`${name}: its "${csrf.name}" input is disabled, so the form does not send it`);
    }
    if (csrfInputs.length === 0) {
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
        problems.push(`${name}: its "${csrf.name}" input is of type "${input.type}", not hidden`);
      }
      if (!pattern.test(input.value)) {
        problems.push(
          `${name}: its "${csrf.name}" value is not a CSRF value of the contract (${csrf.pattern})`
        );
      }
    }
    for (const submitter of form.submitters) {
      const button = `${name}, button ${submitter.label}`;
      if (
        submitter.formaction !== null &&
        (submitter.resolvedFormaction === null ||
          new URL(submitter.resolvedFormaction).origin !== origin)
      ) {
        problems.push(`${button}, posts to ${submitter.formaction} (formaction), off ${origin}`);
      }
      if (submitter.formmethod !== null && submitter.formmethod.trim().toLowerCase() !== 'post') {
        problems.push(`${button}, has formmethod "${submitter.formmethod}": an answer is a POST`);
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

/** Reads the page's forms and judges them; one line per problem. */
export async function checkForms(page: Page, origin: string, csrf: CsrfField): Promise<string[]> {
  return formProblems(await page.evaluate(readForms, csrf.name), origin, csrf);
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
  const urlAttributes = new Set(['href', 'src', 'action', 'formaction', 'data', 'xlink:href']);
  const snippet = (text: string) => JSON.stringify(text.replace(/\s+/g, ' ').trim().slice(0, 60));
  const found: string[] = [];
  const visit = (scope: ParentNode) => {
    for (const element of Array.from(scope.querySelectorAll('*'))) {
      const tag = element.localName;
      for (const attribute of Array.from(element.attributes)) {
        const name = attribute.name.toLowerCase();
        if (name.startsWith('on')) {
          found.push(`an event handler, <${tag} ${name}=${snippet(attribute.value)}>`);
        } else if (urlAttributes.has(name) && /^\s*javascript:/i.test(attribute.value)) {
          found.push(`a javascript: URL, <${tag} ${name}=${snippet(attribute.value)}>`);
        }
      }
      if (tag === 'script') {
        const type = (element.getAttribute('type') ?? '').trim().toLowerCase();
        const src = element.getAttribute('src');
        if (runs.has(type)) {
          if (src === null) {
            found.push(`an inline <script>: ${snippet(element.textContent ?? '')}`);
          } else if (/^\s*(?:data|blob|javascript):/i.test(src)) {
            found.push(`a <script src> that is no file: ${snippet(src)}`);
          }
        }
      }
      if (tag === 'template') visit((element as HTMLTemplateElement).content);
      if (element.shadowRoot) visit(element.shadowRoot);
    }
  };
  visit(html === null ? document : new DOMParser().parseFromString(html, 'text/html'));
  return found;
}

// --- Requests -----------------------------------------------------------------------------------

/** A request as the origin check needs it. */
export interface RequestFacts {
  url: string;
  /** The main frame's own navigation: the page itself, or where a form or a redirect leads. */
  pageNavigation: boolean;
}

/**
 * The requests that leave `origin`: anything a page loads or a frame opens from elsewhere, or
 * from a `data:` or `blob:` URL. The main frame's own navigations are the page, not what it asks
 * for. One line per distinct URL.
 */
export function foreignRequests(requests: readonly RequestFacts[], origin: string): string[] {
  const urls = new Set<string>();
  for (const request of requests) {
    if (request.pageNavigation) continue;
    let requestOrigin = 'null';
    try {
      requestOrigin = new URL(request.url).origin;
    } catch {
      // An unparsable URL is not the page's origin.
    }
    if (requestOrigin !== origin) urls.add(request.url);
  }
  return [...urls].map((url) => `requests ${url.slice(0, 200)}, off ${origin}`);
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
    return this.requests.slice(from).map((request) => factsOf(request, this.page));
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
