// @vitest-environment jsdom
import { render, screen, within } from '@testing-library/react';
import { renderToString } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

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

function renderRow(setting: SettingMetadata, value: unknown, label = 'Minimum password length') {
  return render(
    <SettingRow
      setting={setting}
      label={label}
      value={value}
      control={(field) => <Input {...field} defaultValue={String(value ?? '')} />}
    />
  );
}

describe('SettingRow', () => {
  it('shows the explanation, the docs link and the default mark for a value that is not the default', () => {
    renderRow(MIN_LENGTH, 12);
    const row = screen.getByRole('group', { name: 'Minimum password length' });
    expect(row.getAttribute('data-not-default')).toBe('');
    expect(within(row).getByText('Not the default')).toBeTruthy();
    expect(row.textContent).toContain('The fewest characters a new password may have.');
    expect(row.textContent).toContain('The default is 15.');
    const docs = within(row).getByRole('link', {
      name: 'Learn more about Minimum password length',
    });
    expect(docs.getAttribute('href')).toBe(MIN_LENGTH.docs);
    expect(docs.textContent).toBe('Learn more');
  });

  it('marks nothing for the default value, and still explains it', () => {
    renderRow(MIN_LENGTH, 15);
    const row = screen.getByRole('group', { name: 'Minimum password length' });
    expect(row.hasAttribute('data-not-default')).toBe(false);
    expect(within(row).queryByText('Not the default')).toBeNull();
    expect(row.textContent).not.toContain('The default is');
    expect(row.textContent).toContain(MIN_LENGTH.summary);
    expect(within(row).getByRole('link')).toBeTruthy();
  });

  it('compares lists and objects by value, not by identity or key order', () => {
    renderRow({ ...MIN_LENGTH, default: { a: 1, b: [1, 2] } }, { b: [1, 2], a: 1 });
    expect(screen.queryByText('Not the default')).toBeNull();
  });

  it('reads a set in any order as the default, and an ordered list only in its own', () => {
    const scopes = ['openid', 'profile', 'email'];
    const { unmount } = renderRow(
      { ...MIN_LENGTH, default: scopes, direction: 'subset-is-stricter' },
      ['email', 'openid', 'profile']
    );
    expect(screen.queryByText('Not the default')).toBeNull();
    unmount();
    renderRow({ ...MIN_LENGTH, default: scopes, direction: 'ordered' }, [
      'email',
      'openid',
      'profile',
    ]);
    expect(screen.getByText('Not the default')).toBeTruthy();
  });

  it('labels the control and describes it by the explanation and the mark', () => {
    renderRow(MIN_LENGTH, 12);
    const input = screen.getByRole('textbox', { name: 'Minimum password length' });
    const described = (input.getAttribute('aria-describedby') ?? '')
      .split(' ')
      .map((id) => document.getElementById(id)?.textContent)
      .join(' ');
    expect(described).toContain(MIN_LENGTH.summary);
    expect(described).toContain('Not the default');
  });

  it('shows a secret as set or not set, never its value, and never a default', () => {
    renderRow(SMTP_PASSWORD, 'hunter2-the-real-password', 'SMTP password');
    const row = screen.getByRole('group', { name: 'SMTP password' });
    expect(row.textContent).toContain('Secret: Set');
    expect(row.textContent).not.toContain('hunter2');
    expect(row.textContent).not.toContain('The default is');
    expect(row.textContent).not.toContain('Not the default');
  });

  it('draws no docs link that is not an https URL', () => {
    renderRow({ ...MIN_LENGTH, docs: 'javascript:alert(1)' }, 12);
    expect(screen.queryByRole('link')).toBeNull();
  });

  it('renders on the server', () => {
    const html = renderToString(
      <SettingRow
        setting={MIN_LENGTH}
        label="Minimum password length"
        value={12}
        control={(field) => <Input {...field} name="minLength" defaultValue="12" />}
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

  it('never shows the value', () => {
    render(<SecretValue value="s3cr3t" />);
    expect(document.body.textContent).toBe('Set');
  });
});

describe('KeyValueList', () => {
  it('lists each name with its value, and masks a secret', () => {
    render(
      <KeyValueList
        aria-label="Client"
        items={[
          { key: 'id', label: 'Client ID', value: 'app-7d1f0c', mono: true },
          { key: 'secret', label: 'Client secret', value: 'qs_9b2e4c', secret: true },
          { key: 'none', label: 'Signing key', value: null, secret: true },
        ]}
      />
    );
    const terms = screen.getAllByRole('term').map((term) => term.textContent);
    const definitions = screen.getAllByRole('definition').map((value) => value.textContent);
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
  { id: 'u1', email: 'ada@example.com', verified: true, totpSecret: 'JBSWY3DPEHPK3PXP' },
  { id: 'u2', email: 'grace@example.com', verified: false, totpSecret: null },
];

const COLUMNS: DataTableColumn<User>[] = [
  { key: 'email', header: 'Email', sortable: true, rowHeader: true },
  { key: 'verified', header: 'Verified', sortable: true },
  { key: 'totpSecret', header: 'Authenticator', secret: true, cell: (user) => user.totpSecret },
];

describe('DataTable', () => {
  it('shows the rows, a row header per row, and masks a secret column without calling its cell', () => {
    render(<DataTable caption="Users" columns={COLUMNS} rows={USERS} rowKey={(user) => user.id} />);
    const table = screen.getByRole('table', { name: 'Users' });
    expect(
      within(table)
        .getAllByRole('rowheader')
        .map((cell) => cell.textContent)
    ).toEqual(['ada@example.com', 'grace@example.com']);
    expect(table.textContent).toContain('On');
    expect(table.textContent).toContain('Off');
    expect(table.textContent).not.toContain('JBSWY3DPEHPK3PXP');
    expect(
      within(table)
        .getAllByRole('cell')
        .map((cell) => cell.textContent)
    ).toEqual(['On', 'Set', 'Off', 'Not set']);
  });

  it('links each sortable heading to the list in the other order, and marks the sorted one', () => {
    render(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={USERS}
        rowKey={(user) => user.id}
        sort={{ column: 'email', direction: 'ascending' }}
        sortHref={({ column, direction }) => `?sort=${column}&order=${direction}`}
      />
    );
    const headers = screen.getAllByRole('columnheader');
    expect(headers.map((header) => header.getAttribute('aria-sort'))).toEqual([
      'ascending',
      'none',
      null,
    ]);
    expect(
      screen.getByRole('link', { name: 'Email, sort in descending order' }).getAttribute('href')
    ).toBe('?sort=email&order=descending');
    expect(
      screen.getByRole('link', { name: 'Verified, sort in ascending order' }).getAttribute('href')
    ).toBe('?sort=verified&order=ascending');
  });

  it('filters with a GET search form that keeps the other parameters', () => {
    render(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={USERS}
        rowKey={(user) => user.id}
        filter={{ label: 'Filter by email', name: 'q', value: 'ada', keep: { sort: 'email' } }}
      />
    );
    const form = screen.getByRole('search');
    expect(form.getAttribute('method')).toBe('get');
    expect(
      (screen.getByRole('searchbox', { name: 'Filter by email' }) as HTMLInputElement).value
    ).toBe('ada');
    expect(form.querySelector<HTMLInputElement>('input[type="hidden"][name="sort"]')?.value).toBe(
      'email'
    );
    expect(within(form).getByRole('button', { name: 'Filter' })).toBeTruthy();
  });

  it('pages by cursor links, and draws only the ones that exist', () => {
    render(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={USERS}
        rowKey={(user) => user.id}
        pages={{ previous: null, next: '?cursor=eyJpZCI6InUyIn0' }}
      />
    );
    const pages = screen.getByRole('navigation', { name: 'Pages' });
    expect(
      within(pages)
        .getAllByRole('link')
        .map((link) => link.textContent)
    ).toEqual(['Next page']);
    expect(within(pages).getByRole('link').getAttribute('href')).toBe('?cursor=eyJpZCI6InUyIn0');
  });

  it('says it is loading, is empty, or failed', () => {
    const { rerender } = render(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={[]}
        rowKey={(user) => user.id}
        state="loading"
      />
    );
    expect(screen.getByRole('table').getAttribute('aria-busy')).toBe('true');
    expect(screen.getByRole('status').textContent).toBe('Loading…');

    rerender(<DataTable caption="Users" columns={COLUMNS} rows={[]} rowKey={(user) => user.id} />);
    expect(screen.getByRole('table').textContent).toContain('Nothing to show.');

    rerender(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={[]}
        rowKey={(user) => user.id}
        state="failed"
        error={{ message: 'The admin API did not answer.', traceId: 'abc123', retryHref: '?' }}
      />
    );
    const alert = screen.getByRole('alert');
    expect(alert.textContent).toContain('The list could not be loaded.');
    expect(alert.textContent).toContain('Trace ID: abc123');
    expect(within(alert).getByRole('link', { name: 'Try again' })).toBeTruthy();
    expect(screen.queryByRole('table')).toBeNull();
  });

  it('refuses a link that would run a script', () => {
    render(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={USERS}
        rowKey={(user) => user.id}
        pages={{ next: 'javascript:alert(1)' }}
        sortHref={() => 'javascript:alert(1)'}
      />
    );
    expect(screen.queryByRole('link')).toBeNull();
    expect(screen.queryByRole('navigation')).toBeNull();
  });

  it('works without JavaScript: every control is in the server HTML', () => {
    const html = renderToString(
      <DataTable
        caption="Users"
        columns={COLUMNS}
        rows={USERS}
        rowKey={(user) => user.id}
        sortHref={({ column, direction }) => `?sort=${column}&order=${direction}`}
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

  it('refuses plain http when it asks for https', () => {
    expect(safeHref('http://docs.qauth.dev/x', { httpsOnly: true })).toBeUndefined();
  });
});
