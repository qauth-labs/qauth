// @vitest-environment jsdom
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { RefusedResult } from './administration';
import {
  HostForm,
  issuerFaultOf,
  issuerHostOf,
  type RealmDraft,
  RealmForm,
  type RealmRefusal,
  useHostRefusal,
  useRealmRefusal,
} from './realms';

/**
 * THE REALM FORMS (#1505): what each sends, what it refuses before it asks the
 * admin API anything, and where the admin API's refusal shows: on the field.
 */

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

afterEach(() => {
  document.body.innerHTML = '';
});

const en = translatorFor('en');

function render(node: ReactNode) {
  const container = document.createElement('div');
  document.body.append(container);
  const root = createRoot(container);
  act(() => {
    root.render(<I18nProvider locale="en">{node}</I18nProvider>);
  });
  return container;
}

/** The field labelled `label`. */
function fieldOf(container: HTMLElement, label: string): HTMLInputElement {
  const found = [...container.querySelectorAll('label')].find((l) => l.textContent === label);
  const input = found && container.querySelector(`#${CSS.escape(found.htmlFor)}`);
  if (!(input instanceof HTMLInputElement)) throw new Error(`no field ${label}`);
  return input;
}

/** What describes the field: its error and its help. */
const describedBy = (input: HTMLInputElement) =>
  (input.getAttribute('aria-describedby') ?? '')
    .split(' ')
    .map((id) => document.getElementById(id)?.textContent ?? '');

/** Type `value` into the input React renders: its native setter, then an input event. */
function type(input: HTMLInputElement, value: string) {
  act(() => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
  });
}

function submit(container: HTMLElement) {
  act(() => {
    container
      .querySelector('form')
      ?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  });
}

/** What a hook answers, read in a component. */
function read<T>(hook: () => T): T {
  let value: { readonly read: T } | undefined;
  function Probe() {
    value = { read: hook() };
    return null;
  }
  render(<Probe />);
  if (value === undefined) throw new Error('the hook did not run');
  return value.read;
}

const refused = (
  status: number,
  code: string,
  issues?: RefusedResult['issues']
): RefusedResult => ({
  kind: 'refused',
  status,
  code,
  ...(issues === undefined ? {} : { issues }),
});

const NAME = en.t('admin.realms.field.name');
const ISSUER = en.t('admin.realms.field.issuer');
const HOST = en.t('admin.realms.field.endpoint-host');

describe('an issuer', () => {
  it('is https and a host name alone; plain http is for localhost', () => {
    for (const issuer of [
      'https://auth.example.com',
      'https://auth.example.com:8443',
      'https://münchen.example',
      'http://localhost:3000',
      'http://acme.localhost:3000',
    ]) {
      expect(issuerFaultOf(issuer), issuer).toBeUndefined();
    }
    const faults: Record<string, string> = {
      '': 'required',
      'auth.example.com': 'not-a-url',
      'https://': 'not-a-url',
      'https:auth.example.com': 'not-a-url',
      'https:/auth.example.com': 'not-a-url',
      'https://auth.exa mple.com': 'not-a-url',
      'http://auth.example.com': 'not-https',
      'ftp://auth.example.com': 'not-https',
      'https://auth.example.com/': 'not-an-origin',
      'https://auth.example.com/realms/acme': 'not-an-origin',
      'https://auth.example.com?x=1': 'not-an-origin',
      'https://auth.example.com#x': 'not-an-origin',
      'https://user:secret@auth.example.com': 'not-an-origin',
      'https://*.example.com': 'wildcard',
      'https://192.0.2.10': 'ip-address',
      'https://[2001:db8::1]': 'ip-address',
    };
    for (const [issuer, fault] of Object.entries(faults)) {
      expect(issuerFaultOf(issuer), issuer).toBe(fault);
    }
  });

  it('gives its host as the realm will hold it', () => {
    expect(issuerHostOf('https://Auth.Example.com:8443')).toBe('auth.example.com');
    expect(issuerHostOf('auth.example.com')).toBeNull();
  });
});

describe('the form of a new realm', () => {
  const form = (
    onReview: (draft: RealmDraft) => void,
    refusal: RealmRefusal = { problems: {} },
    initial: RealmDraft = { name: '', issuer: '' }
  ) =>
    render(
      <RealmForm
        heading="New realm"
        body="Body"
        initial={initial}
        problems={refusal.problems}
        notice={refusal.notice}
        locked={false}
        onReview={onReview}
      />
    );

  it('says what is permanent and what is the operator’s before anything is saved', () => {
    const container = form(vi.fn());
    expect(container.textContent).toContain(en.t('admin.realms.before.permanent'));
    expect(container.textContent).toContain(en.t('admin.realms.before.dns-tls'));
  });

  it('names what is missing or wrong on its field, and asks for no review', () => {
    const onReview = vi.fn();
    const container = form(onReview);
    submit(container);
    expect(fieldOf(container, NAME).getAttribute('aria-invalid')).toBe('true');
    expect(describedBy(fieldOf(container, NAME))[0]).toBe(en.t('admin.realms.name.required'));
    expect(describedBy(fieldOf(container, ISSUER))[0]).toBe(en.t('admin.realms.issuer.required'));
    expect(document.activeElement).toBe(fieldOf(container, NAME));

    type(fieldOf(container, NAME), 'Initech');
    // The error goes with the value it was found in, and the focus stays where the admin types,
    // though the issuer is still in error.
    expect(fieldOf(container, NAME).getAttribute('aria-invalid')).not.toBe('true');
    expect(fieldOf(container, ISSUER).getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement).toBe(fieldOf(container, NAME));
    // The same error again takes the focus back to its field.
    submit(container);
    expect(describedBy(fieldOf(container, ISSUER))[0]).toBe(en.t('admin.realms.issuer.required'));
    expect(document.activeElement).toBe(fieldOf(container, ISSUER));
    act(() => fieldOf(container, NAME).focus());
    submit(container);
    expect(document.activeElement).toBe(fieldOf(container, ISSUER));

    type(fieldOf(container, ISSUER), 'https://*.initech.example');
    submit(container);
    expect(describedBy(fieldOf(container, ISSUER))[0]).toBe(en.t('admin.realms.issuer.wildcard'));
    expect(document.activeElement).toBe(fieldOf(container, ISSUER));
    expect(onReview).not.toHaveBeenCalled();
  });

  it('hands the name and the issuer to the review, without spaces around them', () => {
    const onReview = vi.fn();
    const container = form(onReview);
    type(fieldOf(container, NAME), ' Initech ');
    type(fieldOf(container, ISSUER), ' https://initech.example ');
    submit(container);
    expect(onReview).toHaveBeenCalledExactlyOnceWith({
      name: 'Initech',
      issuer: 'https://initech.example',
    });
  });

  it('comes back from a refusal with what was typed, and the reason on the field', () => {
    const draft = { name: 'Initech', issuer: 'https://initech.example' };
    const refusalOf = read(() => useRealmRefusal({ realms: [] }, 'a conflict'));
    const reason = 'Realm host is not a bare host';
    const refusal = refusalOf(
      refused(422, 'unprocessable_content', [{ pointer: '/issuer', message: reason }]),
      draft
    );
    const container = form(vi.fn(), refusal, draft);
    const issuer = fieldOf(container, ISSUER);
    expect(issuer.value).toBe(draft.issuer);
    expect(issuer.getAttribute('aria-invalid')).toBe('true');
    expect(describedBy(issuer)[0]).toBe(reason);
    expect(document.activeElement).toBe(issuer);
  });
});

describe('the admin API’s refusal of a new realm', () => {
  const draft = { name: 'Acme', issuer: 'https://acme-2.example' };
  const acme = {
    id: 'a',
    name: 'Acme',
    issuer: 'https://acme.example',
    operator: false,
    sandboxOf: null,
  };

  it('is told on the name when a realm the admin sees has it, else on the issuer', () => {
    const taken = refused(409, 'already_exists');
    expect(read(() => useRealmRefusal({ realms: [acme] }, 'x'))(taken, draft)).toEqual({
      problems: { name: en.t('admin.realms.name.taken') },
    });
    expect(read(() => useRealmRefusal({ realms: [] }, 'x'))(taken, draft)).toEqual({
      problems: { issuer: en.t('admin.realms.issuer.taken') },
    });
  });

  it('is a notice when the realm’s state refuses it, and stays in the review otherwise', () => {
    const refusalOf = read(() => useRealmRefusal({ realms: [acme] }, 'split first'));
    expect(refusalOf(refused(409, 'conflict'), draft)).toEqual({
      problems: {},
      notice: 'split first',
    });
    expect(refusalOf(refused(503, 'service_unavailable'), draft)).toBeUndefined();
    expect(refusalOf(refused(403, 'forbidden'), draft)).toBeUndefined();
    expect(refusalOf(refused(422, 'unprocessable_content'), draft)).toBeUndefined();
  });
});

describe('the form of an endpoint host', () => {
  it('asks for a host, then hands it over without spaces around it', () => {
    const onReview = vi.fn();
    const container = render(
      <HostForm initial="" problem={undefined} locked={false} onReview={onReview} />
    );
    submit(container);
    expect(describedBy(fieldOf(container, HOST))[0]).toBe(en.t('admin.realms.host.required'));
    type(fieldOf(container, HOST), ' auth.internal ');
    submit(container);
    expect(onReview).toHaveBeenCalledExactlyOnceWith('auth.internal');
  });

  it('shows the admin API’s reason on the field: a wildcard, or a host a realm has', () => {
    const reasonOf = read(() => useHostRefusal());
    const wildcard = 'Realm host is a wildcard; a realm owns exact hosts only';
    expect(
      reasonOf(refused(422, 'unprocessable_content', [{ pointer: '/host', message: wildcard }]))
    ).toBe(wildcard);
    expect(reasonOf(refused(422, 'unprocessable_content'))).toBe(en.t('admin.realms.host.refused'));
    expect(reasonOf(refused(400, 'invalid_request'))).toBe(en.t('admin.realms.host.refused'));
    // Not the host's fault: the review says it.
    expect(reasonOf(refused(409, 'conflict'))).toBeUndefined();
    expect(reasonOf(refused(403, 'forbidden'))).toBeUndefined();

    const taken = reasonOf(refused(409, 'already_exists'));
    expect(taken).toBe(en.t('admin.realms.host.taken'));
    const container = render(
      <HostForm initial="acme.example" problem={taken} locked={false} onReview={vi.fn()} />
    );
    const host = fieldOf(container, HOST);
    expect(host.value).toBe('acme.example');
    expect(host.getAttribute('aria-invalid')).toBe('true');
    expect(describedBy(host)[0]).toBe(taken);
    expect(document.activeElement).toBe(host);
  });
});
