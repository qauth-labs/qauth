import { REALM_POLICY_SETTINGS } from '@qauth-labs/shared-admin-settings';
import { Input } from '@qauth-labs/ui';
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { renderToString } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import type { ApprovalView } from '../server/step-up';
import {
  realmPolicySetting,
  RealmSettingRow,
  useStepUpState,
} from './settings';
import type { SecurityOperationState } from './step-up';

const en = translatorFor('en');

const render = (node: React.ReactNode) =>
  renderToString(<I18nProvider locale="en">{node}</I18nProvider>);

const APPROVAL: ApprovalView = {
  approvalId: 'b3d6a1c2-0000-4000-8000-000000000001',
  approvalUrl:
    'https://operator.example/approvals/realm-1/b3d6a1c2-0000-4000-8000-000000000001',
  twoAdmin: 'mandatory',
  approvalsRequired: 2,
  eligibleApprovers: 2,
  title: 'Change the password policy',
  expiresAt: '2026-12-15T12:05:00.000Z',
};

describe('a realm policy setting on a screen', () => {
  const minLength = realmPolicySetting('password.minLength');

  it('is explained by the generated metadata, and marked when it is not the default', () => {
    const html = render(
      <RealmSettingRow
        path="password.minLength"
        label="Minimum password length"
        value={Number(minLength.default) + 4}
        control={(field) => <Input {...field} name="minLength" />}
      />
    );
    expect(html).toContain(minLength.summary);
    expect(html).toContain(`href="${minLength.docs}"`);
    expect(html).toContain(en.t('ui.setting-row.not-default'));
  });

  it('shows a secret as set or not set, never its value', () => {
    const secret = REALM_POLICY_SETTINGS.settings.find(
      (setting) => setting.secret
    );
    expect(secret).toBeDefined();
    const html = render(
      <RealmSettingRow
        path={secret?.path ?? ''}
        label="Secret"
        value="the-real-password"
        control={(field) => <Input {...field} type="password" />}
      />
    );
    expect(html).not.toContain('the-real-password');
    expect(html).toContain(
      en.t('ui.setting-row.secret', { state: en.t('ui.secret-value.set') })
    );
  });

  it('is never one the metadata lacks', () => {
    expect(() => realmPolicySetting('password.maxLength')).toThrow(
      'no realm policy setting password.maxLength in the metadata'
    );
  });
});

describe('the step-up dialog of a security operation', () => {
  function stateOf(state: SecurityOperationState) {
    let seen: ReturnType<typeof useStepUpState> | undefined;
    function Probe() {
      seen = useStepUpState(state);
      return null;
    }
    render(<Probe />);
    return seen;
  }

  it('is ready, then filing, then waiting on the approval page', () => {
    expect(stateOf({ kind: 'idle' })).toEqual({ kind: 'ready' });
    expect(stateOf({ kind: 'running' })).toEqual({ kind: 'pending' });
    expect(stateOf({ kind: 'waiting', approval: APPROVAL })).toEqual({
      kind: 'waiting',
      approvalUrl: APPROVAL.approvalUrl,
    });
  });

  it('closes once the operation ran', () => {
    expect(
      stateOf({
        kind: 'finished',
        result: { kind: 'done', status: 200, data: {} },
      })
    ).toBe(null);
  });

  it('says why it failed, with the trace id of a refusal', () => {
    expect(
      stateOf({
        kind: 'finished',
        result: { kind: 'closed', reason: 'denied' },
      })
    ).toEqual({
      kind: 'failed',
      message: en.t('admin.step-up.closed', { reason: 'denied' }),
    });
    expect(
      stateOf({
        kind: 'finished',
        result: {
          kind: 'refused',
          status: 403,
          code: 'insufficient_scope',
          traceId: 'tr-1',
        },
      })
    ).toEqual({
      kind: 'failed',
      message: en.t('admin.step-up.refused', {
        errorCode: 'insufficient_scope',
      }),
      traceId: 'tr-1',
    });
    expect(
      stateOf({ kind: 'finished', result: { kind: 'signedOut' } })
    ).toEqual({
      kind: 'failed',
      message: en.t('admin.step-up.signed-out'),
    });
  });

  it('sends the admin to a fresh sign-in', () => {
    expect(
      stateOf({
        kind: 'finished',
        result: { kind: 'signInAgain', url: '/auth/login?fresh' },
      })
    ).toEqual({ kind: 'signInAgain', url: '/auth/login?fresh' });
  });
});
