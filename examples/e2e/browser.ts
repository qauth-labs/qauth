/**
 * Just enough of a browser without JavaScript to sign in on the ceremony app's
 * pages and to hold the BFF's cookie, as
 * `apps/distributed-e2e/src/helpers/browser.ts` does it: a cookie jar, and a
 * reader for the HTML forms the sign-in and consent pages render, submitted
 * with every input and the chosen button as the page rendered them.
 */

/**
 * The cookies one origin set. It keeps names and values only, and honours
 * deletion by `Max-Age=0` or a past `Expires`.
 */
export class CookieJar {
  private readonly cookies = new Map<string, string>();

  /** Store every `Set-Cookie` header of an answer. */
  storeAll(
    setCookie: readonly string[] | undefined,
    now: number = Date.now()
  ): void {
    for (const value of setCookie ?? []) this.store(value, now);
  }

  /** Store one `Set-Cookie` header value. */
  store(setCookie: string, now: number = Date.now()): void {
    const [pair = '', ...attributes] = setCookie.split(';');
    const equals = pair.indexOf('=');
    if (equals <= 0) return;
    const name = pair.slice(0, equals).trim();
    const value = pair.slice(equals + 1).trim();
    let expired = false;
    for (const attribute of attributes) {
      const [key = '', ...rest] = attribute.split('=');
      const attributeValue = rest.join('=').trim();
      switch (key.trim().toLowerCase()) {
        case 'max-age':
          if (/^-?\d+$/.test(attributeValue) && Number(attributeValue) <= 0)
            expired = true;
          break;
        case 'expires': {
          const at = Date.parse(attributeValue);
          if (!Number.isNaN(at) && at <= now) expired = true;
          break;
        }
      }
    }
    if (expired) {
      this.cookies.delete(name);
    } else {
      this.cookies.set(name, value);
    }
  }

  /** A second jar holding the same cookies: the browser as it was at this moment. */
  clone(): CookieJar {
    const copy = new CookieJar();
    for (const [name, value] of this.cookies) copy.cookies.set(name, value);
    return copy;
  }

  /** The names of the cookies held. */
  names(): string[] {
    return [...this.cookies.keys()];
  }

  /** The `Cookie` header, or undefined when the jar is empty. */
  header(): string | undefined {
    if (this.cookies.size === 0) return undefined;
    return [...this.cookies]
      .map(([name, value]) => `${name}=${value}`)
      .join('; ');
  }
}

/** A `<form>` as the page rendered it. */
export interface HtmlForm {
  /** The `action` attribute, as written (relative or absolute). */
  readonly action: string;
  /** Lower-case `method`; `get` when absent, as in HTML. */
  readonly method: string;
  /** Every named `<input>`, in document order, with its rendered value. */
  readonly inputs: ReadonlyArray<{
    readonly name: string;
    readonly type: string;
    readonly value: string;
  }>;
  /** Every named submit `<button>`, in document order. */
  readonly buttons: ReadonlyArray<{
    readonly name: string;
    readonly value: string;
  }>;
}

const ENTITIES: Readonly<Record<string, string>> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
};

/** Decode the character references an HTML attribute value may carry. */
export function decodeHtmlAttribute(value: string): string {
  return value.replace(
    /&(#x[0-9a-f]+|#\d+|[a-z]+);/gi,
    (match, reference: string) => {
      if (reference.startsWith('#')) {
        const code =
          reference[1] === 'x' || reference[1] === 'X'
            ? Number.parseInt(reference.slice(2), 16)
            : Number.parseInt(reference.slice(1), 10);
        return Number.isFinite(code) ? String.fromCodePoint(code) : match;
      }
      return ENTITIES[reference.toLowerCase()] ?? match;
    }
  );
}

/** The attributes of one start tag, names lower-cased. */
function attributesOf(tag: string): Map<string, string> {
  const attributes = new Map<string, string>();
  const pattern =
    /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  // Skip the tag name itself.
  const body = tag.replace(/^<\s*[a-z]+/i, '').replace(/\/?>$/, '');
  for (const match of body.matchAll(pattern)) {
    const name = match[1];
    if (name === undefined) continue;
    const value = match[2] ?? match[3] ?? match[4] ?? '';
    attributes.set(name.toLowerCase(), decodeHtmlAttribute(value));
  }
  return attributes;
}

/** Every `<form>` of a page, in document order. */
export function parseForms(html: string): HtmlForm[] {
  const forms: HtmlForm[] = [];
  for (const match of html.matchAll(/<form\b[^>]*>([\s\S]*?)<\/form>/gi)) {
    const formTag = /^<form\b[^>]*>/i.exec(match[0])?.[0] ?? '<form>';
    const formAttributes = attributesOf(formTag);
    const inner = match[1] ?? '';
    const inputs: { name: string; type: string; value: string }[] = [];
    for (const input of inner.matchAll(/<input\b[^>]*>/gi)) {
      const attributes = attributesOf(input[0]);
      const name = attributes.get('name');
      if (!name) continue;
      const type = (attributes.get('type') ?? 'text').toLowerCase();
      // An unchecked box is not submitted (HTML §4.10.21.4).
      if (
        (type === 'checkbox' || type === 'radio') &&
        !attributes.has('checked')
      )
        continue;
      inputs.push({
        name,
        type,
        value: attributes.get('value') ?? (type === 'checkbox' ? 'on' : ''),
      });
    }
    const buttons: { name: string; value: string }[] = [];
    for (const button of inner.matchAll(/<button\b[^>]*>/gi)) {
      const attributes = attributesOf(button[0]);
      const type = (attributes.get('type') ?? 'submit').toLowerCase();
      const name = attributes.get('name');
      if (type !== 'submit' || !name) continue;
      buttons.push({ name, value: attributes.get('value') ?? '' });
    }
    forms.push({
      action: formAttributes.get('action') ?? '',
      method: (formAttributes.get('method') ?? 'get').toLowerCase(),
      inputs,
      buttons,
    });
  }
  return forms;
}

/**
 * The body a browser sends for a form: every input as rendered, with `fields`
 * overriding or adding values, and the named submit button when one is given.
 *
 * @throws when `submitter` names a button the form does not have
 */
export function formBody(
  form: HtmlForm,
  fields: Readonly<Record<string, string>> = {},
  submitter?: { readonly name: string; readonly value: string }
): URLSearchParams {
  const body = new URLSearchParams();
  const overridden = new Set<string>();
  for (const input of form.inputs) {
    if (input.type === 'submit' || input.type === 'button') continue;
    const override = Object.hasOwn(fields, input.name)
      ? fields[input.name]
      : undefined;
    if (override !== undefined) {
      if (!overridden.has(input.name)) body.append(input.name, override);
      overridden.add(input.name);
    } else {
      body.append(input.name, input.value);
    }
  }
  for (const [name, value] of Object.entries(fields)) {
    if (!overridden.has(name)) body.append(name, value);
  }
  if (submitter) {
    const button = form.buttons.find(
      (candidate) =>
        candidate.name === submitter.name && candidate.value === submitter.value
    );
    if (!button) {
      throw new Error(
        `The form posting to ${form.action} has no ${submitter.name}=${submitter.value} button.`
      );
    }
    body.append(button.name, button.value);
  }
  return body;
}

/**
 * Where a page sends the browser by itself: the URL of its
 * `<meta http-equiv="refresh">`, or undefined for a page without one. The auth
 * server answers a form post that leaves the realm origin with such a page
 * rather than a redirect, which a page's `form-action 'self'` would block.
 */
export function refreshTarget(html: string): string | undefined {
  for (const tag of html.matchAll(/<meta\b[^>]*>/gi)) {
    const attributes = attributesOf(tag[0]);
    if (attributes.get('http-equiv')?.toLowerCase() !== 'refresh') continue;
    return /^\s*\d+\s*;\s*url=(.+)$/i
      .exec(attributes.get('content') ?? '')?.[1]
      ?.trim();
  }
  return undefined;
}

/** A ceremony page the user answers. */
export type CeremonyPage =
  | 'identifier'
  | 'password'
  | 'email_code'
  | 'new_password'
  | 'profile'
  | 'consent';

/** The person before the browser. */
export interface User {
  readonly email: string;
  readonly password: string;
  /** The code mailed to {@link email}, for a sign-up; its new password is {@link password}. */
  readonly mailedCode?: () => Promise<string>;
}

/** A page's own form, filled in by the user. */
export interface PageAnswer {
  readonly page: CeremonyPage;
  /** The form's `action`, as written. */
  readonly action: string;
  readonly body: URLSearchParams;
}

/**
 * How `user` answers a ceremony page: the address, the password, "Allow", or
 * the mailed code and a new password of a sign-up and the optional name a new
 * realm asks for, which stays empty, in the form whose hidden
 * `type` names that step. A page's other forms ("Not you?", "Resend code") name
 * a step too, without its field. Undefined for a page that asks for something
 * else, or that signs up a user without `mailedCode`.
 */
export async function answerPage(
  html: string,
  user: User
): Promise<PageAnswer | undefined> {
  const forms = parseForms(html).filter((form) => form.method === 'post');
  const formOf = (page: CeremonyPage, answers: (form: HtmlForm) => boolean) =>
    forms.find(
      (form) =>
        form.inputs.some(
          ({ name, value }) =>
            name === 'type' && value === `urn:qauth:ia:${page}:v1-rc.0`
        ) && answers(form)
    );
  const takes = (field: string) => (form: HtmlForm) =>
    form.inputs.some(({ name }) => name === field);
  const allow = { name: 'decision', value: 'allow' };

  const identifier = formOf('identifier', takes('login_hint'));
  if (identifier !== undefined) {
    return {
      page: 'identifier',
      action: identifier.action,
      body: formBody(identifier, { login_hint: user.email }),
    };
  }
  const password = formOf('password', takes('password'));
  if (password !== undefined) {
    return {
      page: 'password',
      action: password.action,
      body: formBody(password, { password: user.password }),
    };
  }
  if (user.mailedCode !== undefined) {
    const code = formOf('email_code', takes('otp'));
    if (code !== undefined) {
      return {
        page: 'email_code',
        action: code.action,
        body: formBody(code, { otp: await user.mailedCode() }),
      };
    }
    const newPassword = formOf('new_password', takes('new_password'));
    if (newPassword !== undefined) {
      return {
        page: 'new_password',
        action: newPassword.action,
        body: formBody(newPassword, { new_password: user.password }),
      };
    }
    const profile = formOf('profile', (form) =>
      form.inputs.some(({ name }) => name.startsWith('values.'))
    );
    if (profile !== undefined) {
      return {
        page: 'profile',
        action: profile.action,
        body: formBody(profile),
      };
    }
  }
  const consent = formOf('consent', (form) =>
    form.buttons.some(
      ({ name, value }) => name === allow.name && value === allow.value
    )
  );
  if (consent !== undefined) {
    return {
      page: 'consent',
      action: consent.action,
      body: formBody(consent, {}, allow),
    };
  }
  return undefined;
}
