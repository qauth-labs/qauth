import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { renderToString } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import type { ApprovalView, StepUpResult } from '../server/step-up';
import { ApprovalNotice, runSecurityOperation, StepUpOutcome } from './step-up';

const en = translatorFor('en');

const APPROVAL: ApprovalView = {
  approvalId: 'b3d6a1c2-0000-4000-8000-000000000001',
  approvalUrl:
    'https://operator.example/approvals/realm-1/b3d6a1c2-0000-4000-8000-000000000001',
  twoAdmin: 'recommended',
  approvalsRequired: 1,
  eligibleApprovers: 2,
  title: 'Create a client',
  expiresAt: '2026-12-15T12:05:00.000Z',
};

/** A text as React renders it: HTML-escaped. */
const escaped = (text: string) => text.replace(/'/g, '&#x27;');

const render = (node: React.ReactNode) =>
  renderToString(<I18nProvider locale="en">{node}</I18nProvider>);

describe('the approval notice', () => {
  it('links the approval page and says a second admin is recommended', () => {
    const html = render(<ApprovalNotice approval={APPROVAL} />);
    expect(html).toContain(`href="${APPROVAL.approvalUrl}"`);
    expect(html).toContain('Create a client');
    expect(html).toContain(escaped(en.t('admin.step-up.recommended')));
    expect(html).not.toContain(en.t('admin.step-up.single-admin'));
  });

  it('says when a second admin is mandatory, and warns when none can approve', () => {
    const html = render(
      <ApprovalNotice
        approval={{
          ...APPROVAL,
          twoAdmin: 'mandatory',
          approvalsRequired: 2,
          eligibleApprovers: 0,
        }}
      />
    );
    expect(html).toContain(en.t('admin.step-up.mandatory', { count: 2 }));
    expect(html).toContain(en.t('admin.step-up.single-admin'));
    expect(html).toContain('role="alert"');
  });
});

describe('a security operation from the browser', () => {
  it('starts, continues while it waits, and answers the end', async () => {
    const posted: Record<string, unknown>[] = [];
    const answers: StepUpResult[] = [
      { kind: 'approval', approval: APPROVAL },
      { kind: 'approval', approval: APPROVAL },
      { kind: 'done', status: 201, data: { id: 'client-1' } },
    ];
    const seen: ApprovalView[] = [];
    const result = await runSecurityOperation(
      {
        operation: 'clients.create',
        request: { path: { realmId: 'realm-1' }, body: {} },
      },
      {
        csrf: 'check',
        returnTo: '/clients',
        post: async (body) => {
          posted.push(body);
          return answers.shift() as StepUpResult;
        },
        onApproval: (approval) => seen.push(approval),
      }
    );
    expect(result).toEqual({
      kind: 'done',
      status: 201,
      data: { id: 'client-1' },
    });
    expect(posted.map((body) => body['action'])).toEqual([
      'start',
      'continue',
      'continue',
    ]);
    expect(posted[1]).toEqual({
      csrf: 'check',
      returnTo: '/clients',
      action: 'continue',
      approvalId: APPROVAL.approvalId,
    });
    expect(seen).toHaveLength(2);
  });

  it('gives up after an approval’s lifetime', async () => {
    let calls = 0;
    const result = await runSecurityOperation(
      {
        operation: 'clients.create',
        request: { path: { realmId: 'realm-1' } },
      },
      {
        csrf: 'check',
        returnTo: '/',
        post: async () => {
          calls += 1;
          return { kind: 'approval', approval: APPROVAL };
        },
      }
    );
    expect(result).toEqual({ kind: 'closed', reason: 'expired' });
    expect(calls).toBe(31);
  });

  it('shows each end in words', () => {
    expect(
      render(
        <StepUpOutcome result={{ kind: 'done', status: 201, data: null }} />
      )
    ).toContain(en.t('admin.step-up.done'));
    expect(
      render(<StepUpOutcome result={{ kind: 'closed', reason: 'denied' }} />)
    ).toContain('The approval was declined');
    expect(
      render(
        <StepUpOutcome
          result={{ kind: 'signInAgain', url: '/auth/login?fresh' }}
        />
      )
    ).toContain('href="/auth/login?fresh"');
  });
});
