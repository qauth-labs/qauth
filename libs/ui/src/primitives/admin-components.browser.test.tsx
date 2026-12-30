import { renderToString } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { page } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { safeHref } from '../lib/href';
import { DataTable, type DataTableColumn } from './data-table';
import { Input } from './input';
import { KeyValueList } from './key-value-list';
import { isSecretSet, SecretValue } from './secret-value';
import { type SettingMetadata, SettingRow } from './setting-row';

const MIN_LENGTH: SettingMetadata = {
  path: 'password.minLength',
  summary: 'The fewest characters a new password may have.',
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

function renderRow(
  setting: SettingMetadata,
  value: unknown,
  label = 'Minimum password length'
) {
  return render(
    <SettingRow
      setting={setting}
      label={label}
      value={value}
      control={(field) => (
        <Input {...field} defaultValue={String(value ?? '')} />
      )}
    />
  );
}

describe('SettingRow', () => {
  it('shows the explanation, the docs link and the default mark for a value that is not the default', async () => {
    await renderRow(MIN_LENGTH, 12);
    const group = page.getByRole('group', { name: 'Minimum password length' });
    await expect.element(group.getByText('Not the default')).toBeVisible();
    const row = group.element();
    expect(row.getAttribute('data-not-default')).toBe('');
    expect(row.textContent).toContain(
      'The fewest characters a new password may have.'
    );
    expect(row.textContent).toContain('The default is 15.');
    const docs = group
      .getByRole('link', { name: 'Learn more about Minimum password length' })
      .element();
    expect(docs.getAttribute('href')).toBe(MIN_LENGTH.docs);
    expect(docs.textContent).toBe('Learn more');
  });

  it('marks nothing for the default value, and still explains it', async () => {
    await renderRow(MIN_LENGTH, 15);
    const group = page.getByRole('group', { name: 'Minimum password length' });
    await expect.element(group).toBeVisible();
    const row = group.element();
    expect(row.hasAttribute('data-not-default')).toBe(false);
    expect(group.getByText('Not the default').query()).toBeNull();
    expect(row.textContent).not.toContain('The default is');
    expect(row.textContent).toContain(MIN_LENGTH.summary);
    await expect.element(group.getByRole('link')).toBeVisible();
  });

  it('compares lists and objects by value, not by identity or key order', async () => {
    await renderRow(
      { ...MIN_LENGTH, default: { a: 1, b: [1, 2] } },
      { b: [1, 2], a: 1 }
    );
    await expect.element(page.getByRole('group')).toBeVisible();
    expect(page.getByText('Not the default').query()).toBeNull();
  });

  it('reads a set in any order as the default, and an ordered list only in its own', async () => {
    const scopes = ['openid', 'profile', 'email'];
    const first = await renderRow(
      { ...MIN_LENGTH, default: scopes, direction: 'subset-is-stricter' },
      ['email', 'openid', 'profile']
    );
    await expect.element(page.getByRole('group')).toBeVisible();
    expect(page.getByText('Not the default').query()).toBeNull();
    await first.unmount();
    await renderRow({ ...MIN_LENGTH, default: scopes, direction: 'ordered' }, [
      'email',
      'openid',
      'profile',
    ]);
    await expect.element(page.getByText('Not the default')).toBeVisible();
  });

  it('labels the control and describes it by the explanation and the mark', async () => {
    await renderRow(MIN_LENGTH, 12);
    const input = page
      .getByRole('textbox', { name: 'Minimum password length' })
      .element();
    const described = (input.getAttribute('aria-describedby') ?? '')
      .split(' ')
      .map((id) => document.getElementById(id)?.textContent)
      .join(' ');
    expect(described).toContain(MIN_LENGTH.summary);
    expect(described).toContain('Not the default');
  });

  it('shows a secret as set or not set, never its value, and never a default', async () => {
    await renderRow(
      SMTP_PASSWORD,
      'hunter2-the-real-password',
      'SMTP password'
    );
    const row = page.getByRole('group', { name: 'SMTP password' }).element();
    expect(row.textContent).toContain('Secret: Set');
    expect(row.textContent).not.toContain('hunter2');
    expect(row.textContent).not.toContain('The default is');
    expect(row.textContent).not.toContain('Not the default');
  });

  it('draws no docs link that is not an https URL', async () => {
    await renderRow({ ...MIN_LENGTH, docs: 'javascript:alert(1)' }, 12);
    await expect.element(page.getByRole('group')).toBeVisible();
    expect(page.getByRole('link').query()).toBeNull();
  });

  it('renders on the server', async () => {
    const html = renderToString(
      <SettingRow
        setting={MIN_LENGTH}
        label="Minimum password length"
        value={12}
        control={(field) => (
          <Input {...field} name="minLength" defaultValue="12" />
        )}
      />
    );
    expect(html).toContain('Not the default');
    expect(html).toContain('value="12"');
  });
});

describe('SecretValue', () => {
  it.each([
    ['set', true],
    ['a real secret', true],
    ['not set', false],
    ['', false],
    [null, false],
    [undefined, false],
  ] as const)('reads %j as set: %s', (value, set) => {
    expect(isSecretSet(value)).toBe(set);
  });

  it('never shows the value', async () => {
    await render(<SecretValue value="s3cr3t" />);
    expect(document.body.textContent?.trim()).toBe('Set');
  });
});

describe('KeyValueList', () => {
  it('lists each name with its value, and masks a secret', async () => {
    await render(
      <KeyValueList
        aria-label="Client"
        items={[
          { key: 'id', label: 'Client ID', value: 'app-7d1f0c', mono: true },
          {
            key: 'secret',
            label: 'Client secret',
            value: 'qs_9b2e4c',
            secret: true,
          },
          { key: 'none', label: 'Signing key', value: null, secret: true },
        ]}
      />
    );
    const terms = page
      .getByRole('term')
      .elements()
      .map((term) => term.textContent);
    const definitions = page
      .getByRole('definition')
      .elements()
      .map((value) => value.textContent);
    expect(terms).toEqual(['Client ID', 'Client secret', 'Signing key']);
    expect(definitions).toEqual(['app-7d1f0c', 'Set', 'Not set']);
    expect(document.body.textContent).not.toContain('qs_9b2e4c');
  });
});

interface User {
  id: string;
  email: string;
  verified: boolean;
  totpSecret: string | null;
}

const USERS: User[] = [
  {
    id: 'u1',
    email: 'ada@example.com',
    verified: true,
    totpSecret: 'JBSWY3DPEHPK3PXP',
  },
  { id: 'u2', email: 'grace@example.com', verified: false, totpSecret: null },
];

const COLUMNS: DataTableColumn<User>[] = [
  { key: 'email', header: 'Email', sortable: true, rowHeader: true },
  { key: 'verified', header: 'Verified', sortable: true },
  {
    key: 'totpSecret',
    header: 'Authenticator',
    secret: true,
    cell: (user) => user.totpSecret,
  },
];

describe('DataTable', () => {
  it('shows the rows, a row header per row, and masks a secret column without calling its cell', async () => {
    await render(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={USERS}
        rowKey={(user) => user.id}
      />
    );
    const locator = page.getByRole('table', { name: 'Users' });
    await expect.element(locator).toBeVisible();
    const table = locator.element();
    expect(
      locator
        .getByRole('rowheader')
        .elements()
        .map((cell) => cell.textContent)
    ).toEqual(['ada@example.com', 'grace@example.com']);
    expect(table.textContent).toContain('On');
    expect(table.textContent).toContain('Off');
    expect(table.textContent).not.toContain('JBSWY3DPEHPK3PXP');
    expect(
      locator
        .getByRole('cell')
        .elements()
        .map((cell) => cell.textContent)
    ).toEqual(['On', 'Set', 'Off', 'Not set']);
  });

  it('links each sortable heading to the list in the other order, and marks the sorted one', async () => {
    await render(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={USERS}
        rowKey={(user) => user.id}
        sort={{ column: 'email', direction: 'ascending' }}
        sortHref={({ column, direction }) =>
          `?sort=${column}&order=${direction}`
        }
      />
    );
    const headers = page.getByRole('columnheader').elements();
    expect(headers.map((header) => header.getAttribute('aria-sort'))).toEqual([
      'ascending',
      'none',
      null,
    ]);
    await expect
      .element(
        page.getByRole('link', { name: 'Email, sort in descending order' })
      )
      .toHaveAttribute('href', '?sort=email&order=descending');
    await expect
      .element(
        page.getByRole('link', { name: 'Verified, sort in ascending order' })
      )
      .toHaveAttribute('href', '?sort=verified&order=ascending');
  });

  it('filters with a GET search form that keeps the other parameters', async () => {
    await render(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={USERS}
        rowKey={(user) => user.id}
        filter={{
          label: 'Filter by email',
          name: 'q',
          value: 'ada',
          keep: { sort: 'email' },
        }}
      />
    );
    const search = page.getByRole('search');
    await expect.element(search).toHaveAttribute('method', 'get');
    await expect
      .element(page.getByRole('searchbox', { name: 'Filter by email' }))
      .toHaveValue('ada');
    const form = search.element();
    expect(
      form.querySelector<HTMLInputElement>('input[type="hidden"][name="sort"]')
        ?.value
    ).toBe('email');
    await expect
      .element(search.getByRole('button', { name: 'Filter' }))
      .toBeVisible();
  });

  it('pages by cursor links, and draws only the ones that exist', async () => {
    await render(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={USERS}
        rowKey={(user) => user.id}
        pages={{ previous: null, next: '?cursor=eyJpZCI6InUyIn0' }}
      />
    );
    const pages = page.getByRole('navigation', { name: 'Pages' });
    await expect.element(pages).toBeVisible();
    expect(
      pages
        .getByRole('link')
        .elements()
        .map((link) => link.textContent)
    ).toEqual(['Next page']);
    await expect
      .element(pages.getByRole('link'))
      .toHaveAttribute('href', '?cursor=eyJpZCI6InUyIn0');
  });

  it('says it is loading, is empty, or failed', async () => {
    const view = await render(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={[]}
        rowKey={(user) => user.id}
        state="loading"
      />
    );
    await expect
      .element(page.getByRole('table'))
      .toHaveAttribute('aria-busy', 'true');
    await expect
      .element(page.getByRole('status'))
      .toHaveTextContent('Loading…');

    await view.rerender(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={[]}
        rowKey={(user) => user.id}
      />
    );
    await expect
      .element(page.getByRole('table'))
      .toMatchTextContent('Nothing to show.');

    await view.rerender(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={[]}
        rowKey={(user) => user.id}
        state="failed"
        error={{
          message: 'The admin API did not answer.',
          traceId: 'abc123',
          retryHref: '?',
        }}
      />
    );
    const alert = page.getByRole('alert');
    await expect
      .element(alert)
      .toMatchTextContent('The list could not be loaded.');
    await expect.element(alert).toMatchTextContent('Trace ID: abc123');
    await expect
      .element(alert.getByRole('link', { name: 'Try again' }))
      .toBeVisible();
    expect(page.getByRole('table').query()).toBeNull();
  });

  it('refuses a link that would run a script', async () => {
    await render(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={USERS}
        rowKey={(user) => user.id}
        pages={{ next: 'javascript:alert(1)' }}
        sortHref={() => 'javascript:alert(1)'}
      />
    );
    await expect.element(page.getByRole('table')).toBeVisible();
    expect(page.getByRole('link').elements()).toEqual([]);
    expect(page.getByRole('navigation').elements()).toEqual([]);
  });

  it('works without JavaScript: every control is in the server HTML', async () => {
    const html = renderToString(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={USERS}
        rowKey={(user) => user.id}
        sortHref={({ column, direction }) =>
          `?sort=${column}&order=${direction}`
        }
        filter={{ label: 'Filter by email', name: 'q', value: '' }}
        pages={{ next: '?cursor=c2' }}
      />
    );
    expect(html).toMatch(/<form role="search"[^>]* method="get"/);
    expect(html).toContain('href="?sort=email&amp;order=ascending"');
    expect(html).toContain('href="?cursor=c2"');
  });
});

describe('safeHref', () => {
  it.each([
    ['https://docs.qauth.dev/x', 'https://docs.qauth.dev/x'],
    ['http://127.0.0.1:3000/a', 'http://127.0.0.1:3000/a'],
    ['/auth/login?fresh', '/auth/login?fresh'],
    ['?cursor=a', '?cursor=a'],
    ['javascript:alert(1)', undefined],
    [' JavaScript:alert(1)', undefined],
    ['data:text/html,x', undefined],
  ])('%s → %s', (href, safe) => {
    expect(safeHref(href)).toBe(safe);
  });

  it('refuses plain http when it asks for https', async () => {
    expect(
      safeHref('http://docs.qauth.dev/x', { httpsOnly: true })
    ).toBeUndefined();
  });
});
