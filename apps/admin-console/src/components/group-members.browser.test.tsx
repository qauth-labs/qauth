import { I18nProvider } from '@qauth-labs/ui/i18n';
import type { ReactNode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { page } from 'vitest/browser';
import { render, renderHook } from 'vitest-browser-react';

import {
  groupMemberOf,
  MemberMarks,
  memberPhrase,
  useMemberFields,
} from './group-members';

/** WHO A GROUP'S MEMBER IS: two accounts of one name, told apart. */

// The components take values from the server's modules, whose import chain loads Node's crypto and
// async hooks, which a browser lacks. Nothing here signs or reads a request.
vi.mock('../server/csrf', () => ({ csrfValue: vi.fn(), isCsrfValue: vi.fn() }));
vi.mock('../server/request-context', () => ({ currentRequest: vi.fn() }));

const Providers = ({ children }: { readonly children: ReactNode }) => (
  <I18nProvider locale="en">{children}</I18nProvider>
);

const account = (id: string, identifier: string | null) =>
  ({
    id,
    firstName: 'Grace',
    lastName: 'Hopper',
    credentials: identifier === null ? [] : [{ type: 'password', identifier }],
    invitation: null,
  }) as never;

const FIRST = 'e1000000-0000-4000-8000-0000000000a1';
const SECOND = 'e1000000-0000-4000-8000-0000000000a2';

describe('a member of a group', () => {
  it('is told from another of the same name in the list, the buttons and the review', async () => {
    const [first, second] = [
      groupMemberOf(FIRST, account(FIRST, 'grace@example.com')),
      groupMemberOf(SECOND, account(SECOND, 'other@example.com')),
    ];
    expect(first.label).toBe(second.label);
    expect(memberPhrase(first)).toBe(
      `Grace Hopper, grace@example.com, ${FIRST}`
    );

    await render(<MemberMarks member={second} />, { wrapper: Providers });
    await expect.element(page.getByText('other@example.com')).toBeVisible();
    await expect.element(page.getByText(SECOND)).toBeVisible();

    const { result } = await renderHook(() => useMemberFields(), {
      wrapper: Providers,
    });
    expect(
      result.current(second, true).map(({ before, after }) => [before, after])
    ).toEqual([
      [null, 'Grace Hopper'],
      [null, 'other@example.com'],
      [null, SECOND],
    ]);
  });

  it('is named by its id alone when the account could not be read', () => {
    const member = groupMemberOf(FIRST, null);
    expect(member).toEqual({ id: FIRST, label: FIRST, identifier: null });
    expect(memberPhrase(member)).toBe(FIRST);
  });
});
