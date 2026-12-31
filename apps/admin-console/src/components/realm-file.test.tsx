import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { renderToString } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import type { ImportPlan } from '../server/realm-file';
import { PlanTable } from './realm-file';

const en = translatorFor('en');

type Change = ImportPlan['changes'][number];

/** A client's field the file leaves empty, where the realm holds a value. */
const emptied = (path: string, before: string): Change => ({
  section: 'clients',
  key: 'report-agent',
  path,
  op: 'update',
  before,
  after: null,
  direction: 'tightening',
  class: 'security',
  effects: [],
  permissions: ['clients.security'],
  scopes: ['qauth:admin:security'],
  secret: false,
  environmentBound: false,
  needsSecret: false,
  selected: false,
});

const render = (change: Change) =>
  renderToString(
    <I18nProvider locale="en">
      <PlanTable caption="Changes" changes={[change]} />
    </I18nProvider>
  );

describe('an absent value in a plan’s table', () => {
  it('is no agent mode for a client’s agent mode, as on the client’s page (#1811)', () => {
    const html = render(emptied('max_agent_mode', 'readonly'));
    expect(html).toContain(`>${en.t('admin.clients.agent-mode.none')}</span>`);
    expect(html).not.toContain(`>${en.t('admin.realm-file.no-value')}</span>`);
  });

  it('is none for any other field', () => {
    const html = render(emptied('verified_domain', 'example.com'));
    expect(html).toContain(`>${en.t('admin.realm-file.no-value')}</span>`);
  });
});
