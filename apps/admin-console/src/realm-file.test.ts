import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { environmentOptionsOf } from './components/realm-file';
import { csrfValue } from './server/csrf';
import { type ImportPlan, realmImportInputOf } from './server/realm-file';
import {
  environmentPairOf,
  importQueryOf,
  MAX_SELECTED_PATHS,
  promotionHref,
  realmFileName,
  secretScreenOf,
} from './server/realm-file-path';
import {
  EMPTY_REALM_ID,
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import {
  ACME_SANDBOX_REALM_ID,
  GLOBEX_SANDBOX_REALM_ID,
} from './testing/fake-realm-files';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE REALM FILE SCREENS (#707, ADR-020 fork G, ADR-019 Decision 11),
 * signed in to the fake operator realm: the Export screen and its download,
 * the dry run and the apply of a file's import through the console's import
 * route and step-up function, and the promotion of a paired sandbox, whose
 * values that describe the sandbox's environment stay unselected until the
 * admin selects them.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

const SESSION_COOKIE = '__Host-qauth-session';

/** A plan digest the admin API never made: the right shape, the wrong plan. */
const OTHER_DIGEST = 'A'.repeat(43);

async function signedIn() {
  const setup = await createSignedInApp();
  await setup.browser.signIn();
  const csrf = csrfValue(
    TEST_SESSION_SECRET,
    setup.browser.cookies.get(SESSION_COOKIE) ?? ''
  );
  const action = async (path: string, body: Record<string, unknown>) => {
    const response = await setup.browser.fetch(path, {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ csrf, returnTo: '/realm-file/import', ...body }),
    });
    return (await response.json()) as Record<string, unknown>;
  };
  const importAction = (body: Record<string, unknown>) =>
    action('/actions/realm-import', body);
  const stepUp = (body: Record<string, unknown>) =>
    action('/actions/step-up', body);
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  /** The page at `path`, loaded by a link or a form of `site` (the console's own pages by default). */
  const ownPage = async (path: string, site = 'same-origin') =>
    (
      await setup.browser.fetch(path, { headers: { 'sec-fetch-site': site } })
    ).text();
  /** The dry run of `file` on `realmId`: its plan. */
  const plan = async (realmId: string, file: unknown, prune = false) => {
    const answer = await importAction({ action: 'plan', realmId, prune, file });
    expect(answer['kind'], JSON.stringify(answer)).toBe('plan');
    return answer['plan'] as ImportPlan;
  };
  /** The apply requests the console sent the admin API, oldest first. */
  const applyRequests = () =>
    setup.realm.requests.filter(
      (request) =>
        request.method === 'POST' && request.url.endsWith('/imports/apply')
    );
  return {
    ...setup,
    csrf,
    importAction,
    stepUp,
    page,
    ownPage,
    plan,
    applyRequests,
  };
}

/** The realm file of `realmId` as the fake exports it, changed by `change`. */
function changedFile(
  realm: Awaited<ReturnType<typeof signedIn>>['realm'],
  realmId: string,
  change: (file: Record<string, unknown>) => void
): Record<string, unknown> {
  const file = structuredClone(realm.realmFileOf(realmId)) as Record<
    string,
    unknown
  >;
  change(file);
  return file;
}

const clientsOf = (file: Record<string, unknown>) =>
  file['clients'] as Record<string, unknown>[];

describe('the Export screen', () => {
  it('says what the file holds and leaves out, and links the download and the import', async () => {
    const { page } = await signedIn();
    const html = await page('/realm-file');
    expect(html).toContain('<title>Realm file · Admin console</title>');
    expect(html).toContain('href="/realm-file" aria-current="page"');
    for (const key of [
      'admin.realm-file.holds.policies',
      'admin.realm-file.holds.providers',
      'admin.realm-file.leaves.secrets',
      'admin.realm-file.leaves.hosts-keys',
      'admin.realm-file.leaves.users',
    ] as const) {
      expect(html, key).toContain(en.t(key));
    }
    expect(html).toMatch(
      /<a href="\/realm-file\/download" download="Operator.realm.json"/
    );
    expect(html).toContain('href="/realm-file/import"');
    // The operator realm has no sandbox: nothing to promote.
    expect(html).not.toContain('source=sandbox');
    const acme = await page(`/realm-file?realm=${TENANT_REALM_ID}`);
    expect(acme).toContain(
      `href="/realm-file/download?realm=${TENANT_REALM_ID}"`
    );
    expect(acme).toContain(
      `href="${promotionHref(TENANT_REALM_ID).replaceAll('&', '&amp;')}"`
    );
  });

  it('downloads the realm file, with no secret, for the console’s own pages only', async () => {
    const { browser } = await signedIn();
    const response = await browser.fetch(
      `/realm-file/download?realm=${TENANT_REALM_ID}`,
      {
        headers: { 'sec-fetch-site': 'same-origin' },
      }
    );
    expect(response.status).toBe(200);
    expect(response.headers.get('content-disposition')).toBe(
      'attachment; filename="Acme.realm.json"'
    );
    expect(response.headers.get('cache-control')).toBe('no-store');
    const text = await response.text();
    expect(text.endsWith('}\n')).toBe(true);
    const file = JSON.parse(text) as Record<string, unknown>;
    expect(file).toMatchObject({
      format: 'urn:qauth:realm-file:v1-rc.0',
      realm: 'Acme',
    });
    expect(text).not.toMatch(/"(client_secret|clientSecret|secret)"\s*:/);
    expect(file['policies']).toMatchObject({ mail: { transport: 'log' } });
    const crossSite = await browser.fetch('/realm-file/download', {
      headers: { 'sec-fetch-site': 'cross-site' },
    });
    expect(crossSite.status).toBe(403);
  });
});

describe('a realm file’s dry run', () => {
  it('names the section a file holds that the format does not have', async () => {
    const { importAction, realm } = await signedIn();
    const file = changedFile(realm, OPERATOR_REALM_ID, (it) => {
      it['webhooks'] = [];
    });
    const answer = await importAction({
      action: 'plan',
      realmId: OPERATOR_REALM_ID,
      file,
    });
    expect(answer).toMatchObject({ kind: 'invalid' });
    const issues = answer['issues'] as { pointer: string; message: string }[];
    expect(issues).toEqual([
      expect.objectContaining({
        pointer: '/file/webhooks',
        message: expect.stringContaining(
          '"webhooks" is not a section of a realm file'
        ),
      }),
    ]);
  });

  it('plans deletions only on a prune', async () => {
    const { plan, realm } = await signedIn();
    const file = changedFile(realm, TENANT_REALM_ID, (it) => {
      it['roles'] = [];
    });
    expect((await plan(TENANT_REALM_ID, file)).changes).toEqual([]);
    const pruned = await plan(TENANT_REALM_ID, file, true);
    expect(pruned.changes).toEqual([
      expect.objectContaining({
        section: 'roles',
        key: 'billing',
        op: 'delete',
      }),
    ]);
    expect(pruned.digest).not.toBe((await plan(TENANT_REALM_ID, file)).digest);
  });

  it('refuses a request the import route does not take, before the admin API', async () => {
    const { importAction, realm } = await signedIn();
    const asked = realm.requests.length;
    for (const body of [
      { action: 'plan', realmId: 'not-a-realm', file: {} },
      { action: 'plan', realmId: OPERATOR_REALM_ID },
      {
        action: 'apply',
        realmId: OPERATOR_REALM_ID,
        planDigest: 'short',
        file: {},
      },
      { action: 'delete', realmId: OPERATOR_REALM_ID, file: {} },
    ]) {
      expect(await importAction(body), JSON.stringify(body)).toMatchObject({
        kind: 'refused',
        status: 400,
      });
    }
    expect(realm.requests).toHaveLength(asked);
  });
});

describe('a realm file’s apply', () => {
  it('runs a plan of writes alone at once, with no approval, naming its digest', async () => {
    const { plan, importAction, realm, applyRequests } = await signedIn();
    const file = changedFile(realm, OPERATOR_REALM_ID, (it) => {
      const [docs] = clientsOf(it);
      if (docs !== undefined) docs['name'] = 'Documentation site';
    });
    const planned = await plan(OPERATOR_REALM_ID, file);
    expect(planned).toMatchObject({ class: 'write', approvalRequired: false });
    expect(planned.changes).toEqual([
      expect.objectContaining({
        direction: 'neutral',
        class: 'write',
        path: 'name',
      }),
    ]);
    const asked = realm.approvals().length;
    const answer = await importAction({
      action: 'apply',
      realmId: OPERATOR_REALM_ID,
      prune: false,
      planDigest: planned.digest,
      file,
    });
    expect(answer).toMatchObject({
      kind: 'done',
      status: 200,
      data: { digest: planned.digest },
    });
    expect(realm.approvals()).toHaveLength(asked);
    // The apply names the plan the page showed, in its body and as If-Match.
    const [sent] = applyRequests();
    expect(sent?.headers.get('if-match')).toBe(`"${planned.digest}"`);
    expect(JSON.parse(sent?.body ?? '{}')).toMatchObject({
      mode: 'apply',
      prune: false,
      planDigest: planned.digest,
    });
    expect(realm.realmFileOf(OPERATOR_REALM_ID)).toMatchObject({
      clients: [expect.objectContaining({ name: 'Documentation site' })],
    });
  });

  it('refuses a digest that names another plan, and applies nothing', async () => {
    const { plan, importAction, realm } = await signedIn();
    const file = changedFile(realm, OPERATOR_REALM_ID, (it) => {
      const [docs] = clientsOf(it);
      if (docs !== undefined) docs['name'] = 'Documentation site';
    });
    await plan(OPERATOR_REALM_ID, file);
    const before = realm.realmFileOf(OPERATOR_REALM_ID);
    expect(
      await importAction({
        action: 'apply',
        realmId: OPERATOR_REALM_ID,
        prune: false,
        planDigest: OTHER_DIGEST,
        file,
      })
    ).toMatchObject({ kind: 'refused', status: 409, code: 'plan_changed' });
    expect(realm.realmFileOf(OPERATOR_REALM_ID)).toEqual(before);
    expect(realm.appliedImports()).toEqual([]);
  });

  it('runs a plan with a security change only once its approval, bound to the digest, is approved', async () => {
    const { plan, importAction, stepUp, realm } = await signedIn();
    const file = changedFile(realm, TENANT_REALM_ID, (it) => {
      clientsOf(it).push({
        client_id: 'acme-billing',
        name: 'Billing',
        grant_types: ['client_credentials'],
        token_endpoint_auth_method: 'client_secret_basic',
      });
    });
    const planned = await plan(TENANT_REALM_ID, file);
    expect(planned).toMatchObject({
      class: 'security',
      approvalRequired: true,
    });
    const started = await importAction({
      action: 'apply',
      realmId: TENANT_REALM_ID,
      prune: false,
      planDigest: planned.digest,
      file,
      reason: 'Release 12',
    });
    expect(started).toMatchObject({
      kind: 'approval',
      approval: { title: 'Apply a realm-file import' },
    });
    const approvalId = (started['approval'] as { approvalId: string })
      .approvalId;
    const filed = realm
      .approvalRecords()
      .find((record) => record.id === approvalId);
    expect(filed).toMatchObject({
      operation: 'realms.imports.apply',
      reason: 'Release 12',
    });
    // Nothing ran before the approval.
    expect(realm.appliedImports()).toEqual([]);
    realm.decide(approvalId, 'approved');
    const done = await stepUp({ action: 'continue', approvalId });
    expect(done).toMatchObject({ kind: 'done', status: 200 });
    const secrets = (
      done['data'] as { createdClientSecrets: { client_id: string }[] }
    ).createdClientSecrets;
    expect(secrets).toEqual([
      expect.objectContaining({ client_id: 'acme-billing' }),
    ]);
    expect(realm.appliedImports()).toEqual([
      expect.objectContaining({ planDigest: planned.digest }),
    ]);
  });

  it('needs a new approval once the plan changed', async () => {
    const { plan, importAction, stepUp, realm } = await signedIn();
    const file = changedFile(realm, TENANT_REALM_ID, (it) => {
      clientsOf(it).push({
        client_id: 'acme-kiosk',
        name: 'Kiosk',
        grant_types: ['client_credentials'],
      });
    });
    const planned = await plan(TENANT_REALM_ID, file);
    const started = await importAction({
      action: 'apply',
      realmId: TENANT_REALM_ID,
      prune: false,
      planDigest: planned.digest,
      file,
    });
    const approvalId = (started['approval'] as { approvalId: string })
      .approvalId;
    // The realm moves before the approval: a write of another import changes its version.
    const rename = changedFile(realm, TENANT_REALM_ID, (it) => {
      const [first] = clientsOf(it);
      if (first !== undefined) first['name'] = 'Renamed';
    });
    const renamed = await plan(TENANT_REALM_ID, rename);
    expect(
      await importAction({
        action: 'apply',
        realmId: TENANT_REALM_ID,
        prune: false,
        planDigest: renamed.digest,
        file: rename,
      })
    ).toMatchObject({ kind: 'done' });
    realm.decide(approvalId, 'approved');
    // The approved request names the old plan: refused, and the kiosk client is not created.
    expect(await stepUp({ action: 'continue', approvalId })).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'plan_changed',
    });
    expect(
      clientsOf(realm.realmFileOf(TENANT_REALM_ID) ?? {})
    ).not.toContainEqual(expect.objectContaining({ client_id: 'acme-kiosk' }));
    // The new plan of the same file has another digest, which a new approval binds to.
    const again = await plan(TENANT_REALM_ID, file);
    expect(again.digest).not.toBe(planned.digest);
  });
});

describe('the promotion of a paired sandbox', () => {
  it('withholds every value that describes the sandbox’s environment until it is selected', async () => {
    const { page, ownPage } = await signedIn();
    const html = await page(
      `/realm-file/import?realm=${EMPTY_REALM_ID}&source=sandbox`
    );
    expect(html).toContain('<title>Promote to live · Admin console</title>');
    // Each value is offered unselected.
    const boxes = html.match(/<input[^>]*name="select"[^>]*>/g) ?? [];
    expect(boxes.length).toBeGreaterThanOrEqual(3);
    for (const box of boxes) expect(box).not.toContain('checked');
    for (const path of [
      '/policies/posture/maxEnvironmentLaxity',
      '/clients/globex-portal/environment',
      '/clients/globex-portal/redirect_uris/http:~1~1localhost:3000~1callback',
    ]) {
      expect(html, path).toContain(`value="${path}"`);
    }
    // The plan holds none of them, and the rest of the sandbox's changes.
    expect(html).not.toContain('data-path="posture.maxEnvironmentLaxity"');
    expect(html).toContain('data-path="password.minLength"');
    expect(html).toContain('data-key="globex-reports"');
    // The SMTP password the sandbox's mail needs is set on the Email screen.
    expect(html).toContain(`href="/settings/email?realm=${EMPTY_REALM_ID}"`);

    const selectedPath = `/realm-file/import?realm=${EMPTY_REALM_ID}&source=sandbox&select=${encodeURIComponent('/policies/posture/maxEnvironmentLaxity')}&prune=true`;
    // The page's own form selects it.
    const selected = await ownPage(selectedPath);
    expect(selected).not.toContain('data-selection-dropped');
    expect(selected).toMatch(
      /<input[^>]*name="select" checked="" value="\/policies\/posture\/maxEnvironmentLaxity"/
    );
    expect(selected).toMatch(
      /data-path="posture.maxEnvironmentLaxity"[^>]*data-selected="true"/
    );
    // The others stay withheld.
    expect(selected).not.toContain('data-path="environment"');

    // A link from another page, or an address pasted, selects nothing and prunes nothing: the
    // page says the link asked for it.
    // A link of another site, or of a sibling host, opens the page that leads on to this one, and
    // its link says the same.
    const arrival = await ownPage(selectedPath, 'cross-site');
    const onward =
      arrival.match(/<a[^>]*href="([^"]*realm-file[^"]*)"/)?.[1] ?? '';
    for (const [site, path] of [
      ['same-origin', onward.replaceAll('&amp;', '&')],
      ['none', selectedPath],
    ] as const) {
      const linked = await ownPage(path, site);
      expect(linked, site).toContain('data-selection-dropped');
      expect(linked, site).not.toMatch(
        /<input[^>]*name="(select|prune)"[^>]*checked/
      );
      expect(linked, site).toMatch(
        /data-path="posture.maxEnvironmentLaxity"|value="\/policies\/posture\/maxEnvironmentLaxity"/
      );
      expect(linked, site).not.toMatch(/data-selected="true"/);
    }
  });

  it('says so for a realm with no paired sandbox, and names a selection the sandbox does not hold', async () => {
    const { page, ownPage } = await signedIn();
    expect(await page('/realm-file/import?source=sandbox')).toContain(
      en.t('admin.realm-file.promote.no-sandbox')
    );
    const unknown = await ownPage(
      `/realm-file/import?realm=${EMPTY_REALM_ID}&source=sandbox&select=${encodeURIComponent('/clients/nobody/environment')}`
    );
    expect(unknown).toContain('/source/select/0');
  });

  it('finds the pair of a realm the first page of the realm list leaves out', async () => {
    // The list's first page holds the operator realm and Acme alone: no sandbox, nor Globex.
    const setup = await createSignedInApp({ realmPageSize: 2 });
    await setup.browser.signIn();
    const page = async (path: string) =>
      (await setup.browser.fetch(path)).text();
    const acme = await page(`/realm-file?realm=${TENANT_REALM_ID}`);
    expect(acme).toContain('data-environment-switch');
    expect(acme).toContain(`realm=${ACME_SANDBOX_REALM_ID}`);
    const sandbox = await page(`/users?realm=${ACME_SANDBOX_REALM_ID}`);
    expect(sandbox).toContain('data-environment-switch');
    expect(sandbox).toContain(`href="/users?realm=${TENANT_REALM_ID}"`);
    const globex = await page(
      `/realm-file/import?realm=${EMPTY_REALM_ID}&source=sandbox`
    );
    expect(globex).not.toContain(en.t('admin.realm-file.promote.no-sandbox'));
    expect(globex).toContain('data-path="password.minLength"');
  });

  it('applies the promotion with the selection, through the step-up', async () => {
    const { importAction, stepUp, realm } = await signedIn();
    const select = ['/policies/posture/maxEnvironmentLaxity'];
    const source = {
      type: 'sandbox',
      realmId: GLOBEX_SANDBOX_REALM_ID,
      select,
    };
    const planned = await importAction({
      action: 'plan',
      realmId: EMPTY_REALM_ID,
      source,
    });
    const plan = planned['plan'] as ImportPlan;
    expect(plan.source.select).toEqual(select);
    const started = await importAction({
      action: 'apply',
      realmId: EMPTY_REALM_ID,
      prune: false,
      planDigest: plan.digest,
      source,
    });
    const approvalId = (started['approval'] as { approvalId: string })
      .approvalId;
    realm.decide(approvalId, 'approved');
    expect(await stepUp({ action: 'continue', approvalId })).toMatchObject({
      kind: 'done',
    });
    const live = realm.realmFileOf(EMPTY_REALM_ID) as {
      policies: { posture: { maxEnvironmentLaxity: string } };
      clients: { client_id: string; environment?: string }[];
    };
    expect(live.policies.posture.maxEnvironmentLaxity).toBe('staging');
    // A value not selected kept the live realm's own.
    expect(
      live.clients.find((client) => client.client_id === 'globex-portal')
        ?.environment
    ).toBe('production');
  });
});

describe('the Sandbox/Live switch', () => {
  it('pairs a live realm with its sandbox, and opens the promotion', async () => {
    const { page } = await signedIn();
    const live = await page(`/realm-file?realm=${TENANT_REALM_ID}`);
    expect(live).toContain('data-environment-switch="live"');
    expect(live).toMatch(
      new RegExp(
        `href="/realm-file\\?realm=${TENANT_REALM_ID}" aria-current="true"`
      )
    );
    expect(live).toContain(`href="/realm-file?realm=${ACME_SANDBOX_REALM_ID}"`);
    expect(live).toContain(en.t('admin.environment-switch.promote'));
    const sandbox = await page(`/users?realm=${ACME_SANDBOX_REALM_ID}`);
    expect(sandbox).toContain('data-environment-switch="sandbox"');
    expect(sandbox).toContain(`href="/users?realm=${TENANT_REALM_ID}"`);
    // The operator realm has no sandbox: no switch.
    expect(await page('/realm-file')).not.toContain('data-environment-switch');
  });
});

describe('what the realm file screens read', () => {
  it('selects no value of the sandbox’s environment until the admin selects it', () => {
    const own = { fromOwnPage: true };
    expect(importQueryOf(new URLSearchParams('source=sandbox'), own)).toEqual({
      promotion: true,
      prune: false,
      select: [],
      dropped: false,
    });
    // A selection counts only for a promotion; each path once, in its order.
    expect(importQueryOf(new URLSearchParams('select=/a'), own).select).toEqual(
      []
    );
    expect(
      importQueryOf(
        new URLSearchParams(
          'source=sandbox&select=/b&select=/a&select=/b&select=c'
        ),
        own
      ).select
    ).toEqual(['/b', '/a']);
    const many = new URLSearchParams('source=sandbox');
    for (let index = 0; index < MAX_SELECTED_PATHS + 5; index += 1)
      many.append('select', `/p${index}`);
    expect(importQueryOf(many, own).select).toHaveLength(MAX_SELECTED_PATHS);
    expect(importQueryOf(new URLSearchParams('prune=true'), own).prune).toBe(
      true
    );
    // Only the console's own pages select: another page's link opens the promotion with nothing.
    expect(
      importQueryOf(
        new URLSearchParams('source=sandbox&select=/a&prune=true'),
        {
          fromOwnPage: false,
        }
      )
    ).toEqual({ promotion: true, prune: false, select: [], dropped: true });
    expect(
      importQueryOf(new URLSearchParams('source=sandbox'), {
        fromOwnPage: false,
      }).dropped
    ).toBe(false);
    // The plan's withheld values are offered unselected; only those the request selected are selected.
    const plan = {
      withheld: [
        {
          path: '/clients/web/environment',
          reason: 'The environment the client declares.',
        },
      ],
      source: {
        type: 'sandbox',
        realmId: GLOBEX_SANDBOX_REALM_ID,
        select: ['/policies/x'],
      },
    } as unknown as ImportPlan;
    expect(environmentOptionsOf(plan)).toEqual([
      {
        path: '/clients/web/environment',
        reason: 'The environment the client declares.',
        selected: false,
      },
      { path: '/policies/x', reason: null, selected: true },
    ]);
  });

  it('pairs realms for an operator-realm admin only', () => {
    const realm = (id: string, sandboxOf: string | null = null) => ({
      id,
      name: id,
      sandboxOf,
    });
    const live = realm('live');
    const sandbox = realm('sandbox', 'live');
    const alone = realm('alone');
    const realms = [live, sandbox, alone];
    expect(
      environmentPairOf({ operator: true, selected: live, realms })
    ).toMatchObject({
      current: 'live',
      sandbox: { id: 'sandbox' },
    });
    expect(
      environmentPairOf({ operator: true, selected: sandbox, realms })
    ).toMatchObject({
      current: 'sandbox',
      live: { id: 'live' },
    });
    expect(
      environmentPairOf({ operator: true, selected: alone, realms })
    ).toBeNull();
    expect(
      environmentPairOf({ operator: false, selected: live, realms })
    ).toBeNull();
  });

  it('takes an import request of the right shape only', () => {
    const file = { format: 'urn:qauth:realm-file:v1-rc.0', realm: 'Acme' };
    expect(
      realmImportInputOf({ action: 'plan', realmId: TENANT_REALM_ID, file })
    ).toEqual({
      action: 'plan',
      realmId: TENANT_REALM_ID,
      prune: false,
      file,
    });
    const source = {
      type: 'sandbox',
      realmId: ACME_SANDBOX_REALM_ID,
      select: ['/a'],
    };
    expect(
      realmImportInputOf({
        action: 'apply',
        realmId: TENANT_REALM_ID,
        planDigest: OTHER_DIGEST,
        source,
      })
    ).toMatchObject({ action: 'apply', planDigest: OTHER_DIGEST, source });
    for (const refused of [
      { action: 'plan', realmId: TENANT_REALM_ID, file, source },
      { action: 'plan', realmId: TENANT_REALM_ID, file: [] },
      { action: 'plan', realmId: TENANT_REALM_ID, file, prune: 'yes' },
      {
        action: 'plan',
        realmId: TENANT_REALM_ID,
        source: { ...source, type: 'file' },
      },
      {
        action: 'plan',
        realmId: TENANT_REALM_ID,
        source: { ...source, select: ['a'] },
      },
      {
        action: 'apply',
        realmId: TENANT_REALM_ID,
        file,
        planDigest: `${OTHER_DIGEST}=`,
      },
      {
        action: 'apply',
        realmId: TENANT_REALM_ID,
        file,
        planDigest: OTHER_DIGEST,
        reason: 'x'.repeat(501),
      },
    ]) {
      expect(
        realmImportInputOf(refused),
        JSON.stringify(refused)
      ).toBeUndefined();
    }
  });

  it('names the screen of a secret and a portable file name', () => {
    expect(secretScreenOf('mail.smtp.password')).toBe('/settings/email');
    expect(secretScreenOf('identityProviders.corp_1.client_secret')).toBe(
      '/identity-providers/oidc_corp_1'
    );
    expect(
      secretScreenOf('identityProviders.corp/../x.client_secret')
    ).toBeUndefined();
    expect(secretScreenOf('webhooks.signingKey')).toBeUndefined();
    expect(secretScreenOf('constructor')).toBeUndefined();
    expect(realmFileName('Acme')).toBe('Acme.realm.json');
    expect(realmFileName('Acme Corp/ü')).toBe('Acme_Corp__.realm.json');
    expect(realmFileName('..')).toBe('realm.realm.json');
  });
});
