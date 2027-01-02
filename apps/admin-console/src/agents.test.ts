import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { agentAvatarHref, agentOfAvatarPath } from './server/agent-avatar-path';
import { csrfValue } from './server/csrf';
import {
  ACME_BOT_ID,
  NIGHT_WATCH_ID,
  RELEASE_BOT_AVATAR_SHA256,
  RELEASE_BOT_ID,
  RELEASE_BOT_OTHER_TREE_ID,
  RELEASE_BOT_TREE_ID,
} from './testing/fake-agents';
import {
  BILLING_PORTAL_ID,
  CIMD_CLIENT_UUID,
  REPORT_AGENT_ID,
} from './testing/fake-clients';
import {
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import {
  ALAN_USER_ID,
  ANNIE_USER_ID,
  GRACE_USER_ID,
} from './testing/fake-users';
import { ONE_PIXEL_PNG } from './testing/png';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * A USER'S AGENTS (#1730; ADR-014 §13, ADR-020 Appendix), signed in to the fake operator realm: the
 * Agents tab of an account's page, which is there while the admin API serves agents, and an agent's
 * page, with its picture, its public names and its live sessions. Ending them is a security operation
 * that runs only once approved, and is offered only to an admin who may run it; the page then says
 * that the owner can start the agent again, with links to what stops that.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

const SESSION_COOKIE = '__Host-qauth-session';
const AGENT = `/agents/${RELEASE_BOT_ID}`;
const TAB = `/users/${GRACE_USER_ID}?tab=agents`;

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

/** What the page shows a person: its markup, without the data its script reads. */
const shownOf = (html: string) => {
  const [start = '', ...scripts] = html.split('<script');
  return [
    start,
    ...scripts.map((script) => script.split('</script>').slice(1).join('')),
  ].join('');
};

/** The markup of the element of the page that `marked` marks, to the end of its list item. */
const rowOf = (html: string, marked: string) =>
  new RegExp(`<li[^>]*${marked}(?:(?!</li>).)*</li>`, 's').exec(html)?.[0];

async function signedIn(options: Parameters<typeof createSignedInApp>[0] = {}) {
  const setup = await createSignedInApp(options);
  await setup.browser.signIn();
  const csrf = csrfValue(
    TEST_SESSION_SECRET,
    setup.browser.cookies.get(SESSION_COOKIE) ?? ''
  );
  const post = async (body: Record<string, unknown>) => {
    const response = await setup.browser.fetch('/actions/step-up', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ csrf, returnTo: AGENT, ...body }),
    });
    return (await response.json()) as Record<string, unknown>;
  };
  const page = async (path: string) =>
    shownOf(await (await setup.browser.fetch(path)).text());
  /** Ask for the end of the agent's sessions, as its page does. */
  const revoke = (agentId = RELEASE_BOT_ID) =>
    post({
      action: 'start',
      operation: 'agents.revoke',
      request: {
        path: { realmId: OPERATOR_REALM_ID, agentId },
        headers: { 'if-match': '*' },
      },
    });
  /** Ask, have it approved, and go on. */
  const revoked = async (agentId?: string) => {
    const started = await revoke(agentId);
    const { approvalId } = started['approval'] as { approvalId: string };
    setup.realm.decide(approvalId, 'approved');
    return post({ action: 'continue', approvalId });
  };
  return { ...setup, post, page, revoke, revoked };
}

describe('the Agents tab of an account’s page', () => {
  it('lists each agent with its picture, handle, state, visibility and live sessions, a private one marked', async () => {
    const { page } = await signedIn();
    const html = await page(TAB);

    const release = rowOf(html, `data-agent="${RELEASE_BOT_ID}"`);
    expect(release).toContain(
      `src="${escaped(agentAvatarHref(RELEASE_BOT_ID, RELEASE_BOT_AVATAR_SHA256))}"`
    );
    expect(release).toContain(`href="${AGENT}"`);
    expect(release).toContain('Release bot');
    expect(release).toContain('release-bot');
    expect(release).toContain(en.t('admin.agents.active'));
    expect(release).toContain(en.t('admin.agents.public'));
    expect(release).toContain('2 live sessions');

    const night = rowOf(html, `data-agent="${NIGHT_WATCH_ID}"`);
    expect(night).toContain('data-visibility="private"');
    expect(night).toContain(en.t('admin.agents.private'));
    expect(night).toContain('No live session');
    // No picture: the first letter of its name.
    expect(night).not.toContain('<img');
    expect(night).toMatch(/data-avatar="none"[^>]*>N</);
  });

  it('says an account that owns none has none, and shows another realm’s with its address', async () => {
    const { page } = await signedIn();
    expect(await page(`/users/${ALAN_USER_ID}?tab=agents`)).toContain(
      en.t('admin.agents.none')
    );
    const acme = await page(
      `/users/${ANNIE_USER_ID}?realm=${TENANT_REALM_ID}&tab=agents`
    );
    expect(rowOf(acme, `data-agent="${ACME_BOT_ID}"`)).toContain(
      en.t('admin.agents.inactive')
    );
    expect(acme).toContain(
      `href="/agents/${ACME_BOT_ID}?realm=${TENANT_REALM_ID}"`
    );
  });

  it('is not there while the server’s Authority Tree is off, which a 404 says', async () => {
    const on = await signedIn();
    const off = await signedIn({ authorityTree: false });
    const link = `href="${escaped(TAB)}"`;
    for (const path of [`/users/${GRACE_USER_ID}`, TAB]) {
      expect(await on.page(path), path).toContain(link);
      const html = await off.page(path);
      expect(html, path).not.toContain(link);
      // Its address is the overview then.
      expect(html, path).toContain(
        `<a href="/users/${GRACE_USER_ID}" aria-current="page"`
      );
    }
    expect(await off.page(AGENT)).toContain(
      en.t('admin.agents.not-found.heading')
    );
  });

  it('is there, and says so, when the admin’s role does not let them read the agents or the read fails', async () => {
    const { page, realm } = await signedIn();
    const route = `GET users/${GRACE_USER_ID}/agents`;
    realm.failAdminApi('no', { route, status: 403, code: 'forbidden' });
    expect(await page(TAB)).toContain(escaped(en.t('admin.agents.refused')));
    realm.failAdminApi('no', { route });
    expect(await page(TAB)).toContain(
      escaped(en.t('admin.administration.failed'))
    );
    // The other tabs go on.
    expect(await page(`/users/${GRACE_USER_ID}?tab=sessions`)).toContain(
      en.t('admin.users.sessions.heading')
    );
  });
});

describe('an agent’s page', () => {
  it('shows its owner, its public names, and each live session’s type, start, end and live nodes', async () => {
    const { page } = await signedIn();
    const html = await page(AGENT);

    expect(html).toContain(`href="/users/${GRACE_USER_ID}"`);
    expect(html).toContain('Grace Hopper');
    expect(html).toContain('github');
    expect(html).toContain('release-bot[bot]');

    const first = rowOf(html, `data-agent-session="${RELEASE_BOT_TREE_ID}"`);
    expect(first).toContain('data-client="report-agent"');
    expect(first).toContain(`href="/clients/${REPORT_AGENT_ID}"`);
    expect(first).toContain('Started December 28, 2026 at 9:30 AM');
    expect(first).toContain('The approval ends January 27, 2027 at 9:30 AM');
    expect(first).toContain('2 live nodes');
    const second = rowOf(
      html,
      `data-agent-session="${RELEASE_BOT_OTHER_TREE_ID}"`
    );
    expect(second).toContain(en.t('admin.agents.sessions.ends-with-token'));
    expect(second).toContain('1 live node');

    // One whose agent type is gone, and that no date ends.
    const acme = await page(`/agents/${ACME_BOT_ID}?realm=${TENANT_REALM_ID}`);
    expect(acme).toContain(en.t('admin.agents.sessions.no-end'));
    expect(acme).toContain('No live node now');
    expect(acme).not.toContain('Agent type retired-agent');
  });

  it('is not found for an id the realm has no agent for: unknown, malformed, or another realm’s', async () => {
    const { page } = await signedIn();
    for (const id of [GRACE_USER_ID, 'release-bot', ACME_BOT_ID])
      expect(await page(`/agents/${id}`), id).toContain(
        en.t('admin.agents.not-found.heading')
      );
  });

  it('names the owner by their id to an admin who may not read the account', async () => {
    const { page, realm } = await signedIn();
    realm.failAdminApi('no', {
      route: `GET users/${GRACE_USER_ID}`,
      status: 403,
      code: 'forbidden',
    });
    const html = await page(AGENT);
    expect(html).toContain(`Agents of ${GRACE_USER_ID}`);
    expect(html).toContain(`data-agent-session="${RELEASE_BOT_TREE_ID}"`);
  });

  it('says so when the sessions, or the agent, cannot be read', async () => {
    const { page, realm } = await signedIn();
    realm.failAdminApi('no', {
      route: `GET agents/${RELEASE_BOT_ID}/sessions`,
      status: 403,
      code: 'forbidden',
    });
    expect(await page(AGENT)).toContain(
      escaped(en.t('admin.agents.sessions.refused'))
    );
    realm.failAdminApi('no', {
      route: `GET agents/${RELEASE_BOT_ID}`,
      status: 403,
      code: 'forbidden',
    });
    expect(await page(AGENT)).toContain(
      escaped(en.t('admin.agents.refused-one'))
    );
  });

  it('shows no key thumbprint, scope, purpose or session id of a node', async () => {
    const { page } = await signedIn();
    for (const path of [AGENT, TAB])
      // The navigation has a link to the realm's own scopes.
      expect(
        (await page(path)).replaceAll(/<nav\b.*?<\/nav>/gs, ''),
        path
      ).not.toMatch(/thumbprint|jkt|scope|purpose|session_?ref/i);
  });
});

describe('the picture of an agent', () => {
  const PICTURE = agentAvatarHref(RELEASE_BOT_ID, RELEASE_BOT_AVATAR_SHA256);
  const own = { headers: { 'sec-fetch-site': 'same-origin' } };

  it('comes from the console’s own origin, for its own pages and an admin signed in', async () => {
    const { browser, newBrowser, realm } = await signedIn();
    const before = realm.requests.length;
    const answer = await browser.fetch(PICTURE, own);

    expect(answer.status).toBe(200);
    expect(answer.headers.get('content-type')).toBe('image/png');
    expect(answer.headers.get('cache-control')).toBe('private, max-age=300');
    expect(Buffer.from(await answer.arrayBuffer()).toString('base64')).toBe(
      ONE_PIXEL_PNG
    );
    // A list shows many, and the admin API answers one admin only so often: one call for each.
    expect(realm.requests.length - before).toBe(1);

    expect(
      (
        await browser.fetch(PICTURE, {
          headers: { 'sec-fetch-site': 'cross-site' },
        })
      ).status
    ).toBe(403);
    expect((await newBrowser().fetch(PICTURE, own)).status).toBe(401);
  });

  it('is not found for an agent without one, and for another realm’s', async () => {
    const { browser } = await signedIn();
    const sha256 = RELEASE_BOT_AVATAR_SHA256;
    for (const href of [
      agentAvatarHref(NIGHT_WATCH_ID, sha256),
      agentAvatarHref(RELEASE_BOT_ID, sha256, TENANT_REALM_ID),
    ])
      expect((await browser.fetch(href, own)).status, href).toBe(404);
    expect(agentOfAvatarPath('/agents/release-bot/avatar')).toBeUndefined();
  });
});

describe('the end of an agent’s sessions', () => {
  it('runs only once approved, ends both live sessions, and the page loaded again shows none', async () => {
    const { page, post, realm, revoke } = await signedIn();

    const started = await revoke();

    expect(started).toMatchObject({
      kind: 'approval',
      approval: {
        title: 'End every session of an agent',
        twoAdmin: 'recommended',
      },
    });
    // Nothing ran before the approval.
    expect(await page(AGENT)).toContain(
      `data-agent-session="${RELEASE_BOT_TREE_ID}"`
    );
    const { approvalId } = started['approval'] as { approvalId: string };
    realm.decide(approvalId, 'approved');
    expect(await post({ action: 'continue', approvalId })).toMatchObject({
      kind: 'done',
      data: { endedSessions: 2, endedNodes: 3 },
    });

    const html = await page(
      `${AGENT}?done=revoked&types=${REPORT_AGENT_ID},${CIMD_CLIENT_UUID}`
    );
    expect(html).toContain(en.t('admin.agents.done.revoked'));
    expect(html).toContain(en.t('admin.agents.sessions.none'));
    expect(html).not.toContain('data-agent-session=');
    // The owner can start it again: both ways to stop that are linked.
    expect(html).toContain(escaped(en.t('admin.agents.done.again')));
    expect(html).toContain(
      `<a href="/users/${GRACE_USER_ID}" class="underline`
    );
    for (const id of [REPORT_AGENT_ID, CIMD_CLIENT_UUID])
      expect(html).toContain(`href="/clients/${id}?tab=danger"`);
  });

  it('asks for a second admin where the realm’s two-admin rule does', async () => {
    const { revoke } = await signedIn({ twoAdmin: 'mandatory' });
    expect(await revoke()).toMatchObject({
      approval: { twoAdmin: 'mandatory', approvalsRequired: 2 },
    });
  });

  it('succeeds for an agent with no live session, and says that nothing was live', async () => {
    const { page, revoked } = await signedIn();
    expect(await revoked(NIGHT_WATCH_ID)).toMatchObject({
      kind: 'done',
      data: { endedSessions: 0 },
    });
    const html = await page(`/agents/${NIGHT_WATCH_ID}?done=nothing-live`);
    expect(html).toContain(en.t('admin.agents.done.nothing-live'));
    // No session was shown, so no one agent type is named.
    expect(html).toContain('href="/clients?kind=agent"');
  });

  it('names no agent type an address makes up, and says nothing for another word', async () => {
    const { page } = await signedIn();
    const html = await page(
      `${AGENT}?done=revoked&types=evil,${GRACE_USER_ID},${BILLING_PORTAL_ID}`
    );
    expect(html).toContain('href="/clients?kind=agent"');
    expect(html).not.toContain('evil');
    // A client of the realm that is no agent is not offered to be disabled.
    expect(html).not.toContain(BILLING_PORTAL_ID);
    expect(await page(`${AGENT}?done=gone`)).not.toContain('data-outcome');
  });

  it('shows the live sessions beside an end that only the address claims, whatever page it asks for', async () => {
    const { page } = await signedIn();
    // Page 2 of the two sessions is empty.
    expect(await page(`${AGENT}?cursor=o:2`)).not.toContain(
      'data-agent-session='
    );
    const html = await page(`${AGENT}?done=revoked&cursor=o:2`);
    expect(html).toContain(`data-agent-session="${RELEASE_BOT_TREE_ID}"`);
    expect(html).toContain(`data-agent-session="${RELEASE_BOT_OTHER_TREE_ID}"`);
  });

  it('is offered to no viewer, who sees the tab and the sessions, and is refused if they ask', async () => {
    const { page, revoke } = await signedIn({ viewer: true });
    expect(await page(TAB)).toContain(`data-agent="${RELEASE_BOT_ID}"`);
    const html = await page(AGENT);
    expect(html).toContain(`data-agent-session="${RELEASE_BOT_TREE_ID}"`);
    expect(html).toContain(en.t('admin.agents.revoke.not-allowed'));
    expect(html).not.toContain(escaped(en.t('admin.agents.revoke.open')));
    expect(await revoke()).toMatchObject({ kind: 'refused', status: 403 });

    const admin = await signedIn();
    expect(await admin.page(AGENT)).toContain(
      escaped(en.t('admin.agents.revoke.open'))
    );
  });
});
