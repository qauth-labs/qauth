import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import {
  DELIVERIES_PAGE_SIZE,
  deliveryFiltersOf,
  readDeliveryPage,
  readTestDelivery,
  TEST_READS_MAX,
} from './server/webhooks';
import {
  EMPTY_REALM_ID,
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import {
  CRM_WEBHOOK_ID,
  DESTINATION_REFUSED,
  FAILING_WEBHOOK_ID,
  MONITORING_WEBHOOK_ID,
  TESTED_EVENT_ID,
} from './testing/fake-webhooks';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE WEBHOOK SCREENS (#1509), signed in to the fake operator realm: the list
 * and its empty state, the page that adds a webhook, a webhook's page with
 * its settings and its delivery history, and the admin operations they run
 * through the console's step-up function. Every change is a security
 * operation that runs only once its approval is approved, and no page holds a
 * signing secret: the answer of the operation that made it does, once.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');
const SESSION_COOKIE = '__Host-qauth-session';
const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';
const CHANGE = 'urn:qauth:event:admin.change_applied:v1-rc.0';
const SECRET = /^whsec_[A-Za-z0-9+/]{43}=$/;

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

async function signedIn() {
  const setup = await createSignedInApp();
  await setup.browser.signIn();
  const csrf = csrfValue(
    TEST_SESSION_SECRET,
    setup.browser.cookies.get(SESSION_COOKIE) ?? ''
  );
  const post = async (body: Record<string, unknown>) => {
    const response = await setup.browser.fetch('/actions/step-up', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ csrf, returnTo: '/webhooks', ...body }),
    });
    return (await response.json()) as Record<string, unknown>;
  };
  /** Start `operation`, approve its approval as the approval page would, and run it. */
  const runApproved = async (
    operation: string,
    request: Record<string, unknown>
  ) => {
    const started = await post({ action: 'start', operation, request });
    expect(started['kind'], JSON.stringify(started)).toBe('approval');
    const approvalId = (started['approval'] as { approvalId: string })
      .approvalId;
    setup.realm.decide(approvalId, 'approved');
    return post({ action: 'continue', approvalId });
  };
  /** Start `operation`, expecting it refused at once, with no approval filed. */
  const refusedAtOnce = async (
    operation: string,
    request: Record<string, unknown>
  ) => {
    const asked = setup.realm.approvals().length;
    const answer = await post({ action: 'start', operation, request });
    expect(setup.realm.approvals(), operation).toHaveLength(asked);
    return answer;
  };
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  /** Add a webhook: its id and its secret. */
  const added = async (url = 'https://hooks.example/qauth') => {
    const answer = await runApproved('webhooks.create', {
      path: { realmId: OPERATOR_REALM_ID },
      body: {
        url,
        eventTypes: [SIGNED_IN],
        categories: ['user'],
        enabled: true,
      },
    });
    expect(answer, JSON.stringify(answer)).toMatchObject({
      kind: 'done',
      status: 201,
    });
    return answer['data'] as { readonly id: string; readonly secret: string };
  };
  return { ...setup, post, runApproved, refusedAtOnce, page, added };
}

const at = (
  subscriptionId: string,
  etag?: string,
  body?: Record<string, unknown>
) => ({
  path: { realmId: OPERATOR_REALM_ID, subscriptionId },
  ...(etag === undefined ? {} : { headers: { 'if-match': etag } }),
  ...(body === undefined ? {} : { body }),
});

describe('the list of webhooks', () => {
  it('lists each with its destination, events, state and last result', async () => {
    const { page } = await signedIn();
    const html = await page('/webhooks');
    for (const id of [
      MONITORING_WEBHOOK_ID,
      CRM_WEBHOOK_ID,
      FAILING_WEBHOOK_ID,
    ]) {
      expect(html).toContain(`href="/webhooks/${id}"`);
    }
    expect(html).toContain('https://siem.example.com/hooks/qauth');
    expect(html).toContain('Security monitoring');
    expect(html).toContain(en.t('admin.webhooks.events.every'));
    expect(html).toContain(en.t('admin.webhooks.events.count', { count: 2 }));
    expect(html).toContain(en.t('admin.webhooks.state.failing'));
    expect(html).toContain('Delivered on December 5, 2026 at 9:15 AM UTC');
    expect(html).toContain(
      `Trying again, last on December 5, 2026 at 9:15 AM UTC. ${en.t('admin.webhooks.failure.status', { status: '503' })}`
    );
    expect(html).toContain(en.t('admin.webhooks.failure.network'));
    expect(html).toContain('href="/webhooks/new"');
    // The section is in the navigation, as the page the admin is on.
    expect(html).toMatch(/<a[^>]*href="\/webhooks"[^>]*aria-current="page"/);
  });

  it('says what a webhook is for in a realm with none', async () => {
    const { page } = await signedIn();
    const html = await page(`/webhooks?realm=${EMPTY_REALM_ID}`);
    expect(html).toContain('data-empty');
    expect(html).toContain(escaped(en.t('admin.webhooks.empty.body')));
    expect(html).not.toContain('<table');
  });
});

describe('the page that adds a webhook', () => {
  const create = (body: Record<string, unknown>) => ({
    path: { realmId: OPERATOR_REALM_ID },
    body: { eventTypes: [SIGNED_IN], categories: ['user'], ...body },
  });

  it('offers the published event types, and not the test’s', async () => {
    const { page } = await signedIn();
    const html = await page('/webhooks/new');
    expect(html).toContain('data-webhook-form');
    expect(html).toContain('Sign-in refused');
    expect(html).toContain('Admin change applied');
    expect(html).not.toMatch(/<label[^>]*>Webhook test event</);
  });

  it('adds one only once approved, and answers its secret once', async () => {
    const { post, runApproved, page, realm } = await signedIn();
    const request = create({
      url: 'https://hooks.example/qauth',
      description: 'Audit',
    });
    expect(
      await post({ action: 'start', operation: 'webhooks.create', request })
    ).toMatchObject({
      kind: 'approval',
      approval: {
        title: 'Add a webhook: the realm sends its events to the destination',
      },
    });
    const answer = await runApproved('webhooks.create', request);
    expect(answer).toMatchObject({ kind: 'done', status: 201 });
    const { id, secret } = answer['data'] as { id: string; secret: string };
    expect(secret).toMatch(SECRET);
    const html = await page(`/webhooks/${id}?done=created`);
    expect(html).toContain(en.t('admin.webhooks.done.created'));
    expect(html).toContain('https://hooks.example/qauth');
    // No later page holds it, nor does the approval that was filed for it.
    for (const path of [
      `/webhooks/${id}`,
      `/webhooks/${id}?tab=deliveries`,
      '/webhooks',
    ]) {
      expect(await page(path), path).not.toContain('whsec_');
    }
    expect(JSON.stringify(realm.approvals())).not.toContain('whsec_');
  });

  it('names the destination field when the egress check refuses it, once approved', async () => {
    const { runApproved, refusedAtOnce } = await signedIn();
    expect(
      await runApproved(
        'webhooks.create',
        create({ url: 'https://10.0.0.5/hook' })
      )
    ).toMatchObject({
      kind: 'refused',
      status: 422,
      issues: [{ pointer: '/url', message: DESTINATION_REFUSED }],
    });
    expect(
      await refusedAtOnce(
        'webhooks.create',
        create({ url: 'http://hooks.example/' })
      )
    ).toMatchObject({ kind: 'refused', status: 400 });
  });
});

describe('a webhook’s page', () => {
  it('shows its facts, its form, the test, the rotation and the deletion', async () => {
    const { page } = await signedIn();
    const html = await page(`/webhooks/${CRM_WEBHOOK_ID}`);
    expect(html).toContain('https://crm.example.com/qauth/events');
    expect(html).toContain('Consent granted');
    expect(html).toContain('data-webhook-form');
    expect(html).toContain(en.t('admin.webhooks.test.open'));
    expect(html).toContain(en.t('admin.webhooks.rotate.open'));
    expect(html).toContain(en.t('admin.webhooks.delete.open'));
    // Its rotation still overlaps: the page says until when the old secret is valid.
    expect(html).toContain('Valid until December 6, 2026 at 10:30 AM UTC');
    expect(html).toContain(`href="/webhooks/${CRM_WEBHOOK_ID}?tab=deliveries"`);
    expect(html).not.toContain('data-delivery=');
  });

  it('says why QAuth turned one off, and that it takes no test while it is off', async () => {
    const { page, runApproved } = await signedIn();
    const html = await page(`/webhooks/${FAILING_WEBHOOK_ID}`);
    expect(html).toContain(
      escaped(en.t('admin.webhooks.failing', { count: 10 }))
    );
    expect(html).toContain(en.t('admin.webhooks.test.off'));
    expect(
      await runApproved('webhooks.test', at(FAILING_WEBHOOK_ID))
    ).toMatchObject({
      kind: 'refused',
      status: 409,
    });
  });

  it('says it when the realm has no such webhook, another realm’s among them', async () => {
    const { page } = await signedIn();
    for (const path of [
      '/webhooks/f8000000-0000-4000-8000-0000000000ff',
      '/webhooks/not-an-id',
      `/webhooks/${MONITORING_WEBHOOK_ID}?realm=${TENANT_REALM_ID}`,
    ]) {
      expect(await page(path), path).toContain(
        en.t('admin.webhooks.not-found.heading')
      );
    }
  });

  it('changes it only once approved, naming the version its page read', async () => {
    const { runApproved, refusedAtOnce, page } = await signedIn();
    const patch = { enabled: false };
    expect(
      await refusedAtOnce(
        'webhooks.update',
        at(MONITORING_WEBHOOK_ID, undefined, patch)
      )
    ).toMatchObject({ status: 428 });
    expect(
      await refusedAtOnce(
        'webhooks.update',
        at(MONITORING_WEBHOOK_ID, '"1"', patch)
      )
    ).toMatchObject({ status: 412 });
    // A changed destination is checked before the approval is filed.
    expect(
      await refusedAtOnce(
        'webhooks.update',
        at(MONITORING_WEBHOOK_ID, '"2"', { url: 'https://metadata.internal/' })
      )
    ).toMatchObject({
      status: 422,
      issues: [{ pointer: '/url', message: DESTINATION_REFUSED }],
    });
    expect(
      await runApproved(
        'webhooks.update',
        at(MONITORING_WEBHOOK_ID, '"2"', patch)
      )
    ).toMatchObject({
      kind: 'done',
      status: 200,
      data: { enabled: false, version: 3 },
    });
    const html = await page(`/webhooks/${MONITORING_WEBHOOK_ID}?done=updated`);
    expect(html).toContain(en.t('admin.webhooks.done.updated'));
    expect(html).toContain(en.t('admin.webhooks.test.off'));
  });

  it('answers a new secret once, and how long the old one stays valid', async () => {
    const { runApproved, page, added } = await signedIn();
    const { id, secret } = await added();
    const answer = await runApproved(
      'webhooks.rotateSecret',
      at(id, undefined, { overlapSeconds: 3600 })
    );
    const rotated = answer['data'] as {
      secret: string;
      previousSecretExpiresAt: string;
    };
    expect(rotated.secret).toMatch(SECRET);
    expect(rotated.secret).not.toBe(secret);
    const left = Date.parse(rotated.previousSecretExpiresAt) - Date.now();
    expect(left).toBeGreaterThan(3_500_000);
    expect(left).toBeLessThanOrEqual(3_600_000);
    const html = await page(`/webhooks/${id}?done=rotated`);
    expect(html).toContain(en.t('admin.webhooks.done.rotated'));
    expect(html).toContain(en.t('admin.webhooks.field.old-secret'));
    expect(html).not.toContain('whsec_');
    expect(
      await runApproved(
        'webhooks.rotateSecret',
        at(id, undefined, { overlapSeconds: 0 })
      )
    ).toMatchObject({ data: { previousSecretExpiresAt: null } });
  });

  it('deletes it only once approved, against the version its page read', async () => {
    const { runApproved, refusedAtOnce, page, added } = await signedIn();
    const { id } = await added();
    expect(await refusedAtOnce('webhooks.delete', at(id))).toMatchObject({
      status: 428,
    });
    expect(await runApproved('webhooks.delete', at(id, '"1"'))).toMatchObject({
      kind: 'done',
      status: 204,
    });
    const html = await page('/webhooks?done=deleted');
    expect(html).toContain(en.t('admin.webhooks.done.deleted'));
    expect(html).not.toContain(id);
  });
});

describe('the deliveries of a webhook', () => {
  const tab = `/webhooks/${MONITORING_WEBHOOK_ID}?tab=deliveries`;
  const shown = (html: string) =>
    [
      ...html.matchAll(
        /data-delivery="[^"]+" data-event="[^"]+" data-status="([a-z]+)"/g
      ),
    ].map((match) => match[1]);

  it('shows each with its event, result and attempts, newest first', async () => {
    const { page } = await signedIn();
    const html = await page(tab);
    expect(shown(html)).toEqual(['delivered', 'delivered', 'failed']);
    expect(html).toContain('Admin change applied');
    expect(html).toContain(
      en.t('admin.webhooks.deliveries.attempts', { count: 2 })
    );
    expect(html).toContain('Dec 4, 2026, 11:20:31 AM');
    expect(html).toContain(escaped('{"error":"maintenance"}'));
    expect(html).toContain(en.t('admin.webhooks.failure.timeout'));
    expect(html).toContain(
      escaped(
        en.t('admin.webhooks.redeliver.label', {
          event: 'Signed in',
          time: 'Dec 5, 2026, 9:15:00 AM',
        })
      )
    );
  });

  it('shows when the next attempt of a waiting one is due, and offers no second sending', async () => {
    const { page, runApproved } = await signedIn();
    const html = await page(`/webhooks/${CRM_WEBHOOK_ID}?tab=deliveries`);
    expect(shown(html)).toEqual(['pending']);
    expect(html).toContain(
      en.t('admin.webhooks.deliveries.next', {
        time: 'Dec 5, 2026, 9:15:31 AM',
      })
    );
    expect(html).not.toContain(en.t('admin.webhooks.redeliver.open'));
    const [delivery] = /data-delivery="([^"]+)"/.exec(html)?.slice(1) ?? [];
    const request = at(CRM_WEBHOOK_ID);
    expect(
      await runApproved('webhooks.deliveries.redeliver', {
        path: { ...request.path, deliveryId: delivery },
      })
    ).toMatchObject({ kind: 'refused', status: 409 });
  });

  it('narrows the history by result and by event type, and drops a filter it does not know', async () => {
    const { page } = await signedIn();
    expect(shown(await page(`${tab}&result=failed`))).toEqual(['failed']);
    expect(
      shown(await page(`${tab}&type=${encodeURIComponent(CHANGE)}`))
    ).toEqual(['delivered']);
    const none = await page(
      `${tab}&result=failed&type=${encodeURIComponent(CHANGE)}`
    );
    expect(shown(none)).toEqual([]);
    expect(none).toContain(en.t('admin.webhooks.deliveries.no-match'));
    expect(shown(await page(`${tab}&result=lost&type=nonsense`))).toHaveLength(
      3
    );
    expect(
      deliveryFiltersOf(new URLSearchParams('result=pending&type=x'))
    ).toEqual({
      result: 'pending',
      type: null,
    });
  });

  it('says so for a page that is no longer there', async () => {
    const { page } = await signedIn();
    expect(await page(`${tab}&cursor=nowhere`)).toContain(
      en.t('admin.webhooks.deliveries.cursor-lost')
    );
  });

  it('sends a test event, waits for the answer and shows it', async () => {
    const { page, runApproved, added } = await signedIn();
    const { id } = await added();
    const answer = await runApproved('webhooks.test', at(id));
    expect(answer).toMatchObject({ kind: 'done', status: 202 });
    const { eventId } = answer['data'] as { eventId: string };
    const html = await page(`/webhooks/${id}?tab=deliveries&test=${eventId}`);
    expect(html).toContain('data-test-answer="delivered"');
    expect(html).toContain(en.t('admin.webhooks.test.delivered'));
    expect(html).toContain('Webhook test event');
    expect(shown(html)).toEqual(['delivered']);
  });

  it('shows the answer to an earlier test event, and sends nothing again while it is off', async () => {
    const { page } = await signedIn();
    const html = await page(
      `/webhooks/${FAILING_WEBHOOK_ID}?tab=deliveries&test=${TESTED_EVENT_ID}`
    );
    expect(html).toContain('data-test-answer="delivered"');
    expect(shown(html)).toEqual(['failed', 'delivered']);
    expect(html).not.toContain(en.t('admin.webhooks.redeliver.open'));
  });

  it('shows the error a destination answered to the test event', async () => {
    const { page, runApproved, added } = await signedIn();
    const { id } = await added('https://failing.example/hook');
    const { eventId } = (await runApproved('webhooks.test', at(id)))[
      'data'
    ] as {
      eventId: string;
    };
    const html = await page(`/webhooks/${id}?tab=deliveries&test=${eventId}`);
    expect(html).toContain('data-test-answer="pending"');
    expect(html).toContain(
      en.t('admin.webhooks.failure.status', { status: '500' })
    );
    expect(html).toContain('data-next-attempt');
    // An event the history does not hold.
    expect(await page(`/webhooks/${id}?tab=deliveries&test=${id}`)).toContain(
      en.t('admin.webhooks.test.missing')
    );
  });

  it('sends a finished delivery again under the same event id, once approved', async () => {
    const { page, runApproved } = await signedIn();
    const before = await page(tab);
    const [, delivery = '', event = ''] =
      /data-delivery="([^"]+)" data-event="([^"]+)" data-status="failed"/.exec(
        before
      ) ?? [];
    const { path } = at(MONITORING_WEBHOOK_ID);
    expect(
      await runApproved('webhooks.deliveries.redeliver', {
        path: { ...path, deliveryId: delivery },
      })
    ).toMatchObject({ kind: 'done', status: 202, data: { eventId: event } });
    const html = await page(`${tab}&done=redelivered`);
    expect(html).toContain(en.t('admin.webhooks.done.redelivered'));
    expect(html).toContain(
      `data-delivery="${delivery}" data-event="${event}" data-status="pending"`
    );
    expect(await page(tab)).toContain(
      `data-delivery="${delivery}" data-event="${event}" data-status="delivered"`
    );
    // A history of failed deliveries no longer holds it, and says where it is.
    const failed = await page(`${tab}&result=failed&done=redelivered`);
    expect(failed).not.toContain(`data-delivery="${delivery}"`);
    expect(failed).toContain(en.t('admin.webhooks.done.redelivered-moved'));
    expect(failed).toContain(en.t('admin.webhooks.done.redelivered-every'));
  });
});

describe('a page of a narrowed history', () => {
  type Read = Parameters<typeof readDeliveryPage>[0];
  type Delivery = Awaited<ReturnType<Read>>['items'][number];
  const delivery = (id: string, fields: Partial<Delivery> = {}) =>
    ({
      id,
      eventId: id,
      status: 'pending',
      attempts: [],
      ...fields,
    }) as Delivery;

  it('reads on while a call comes back short, and stops after three', async () => {
    const asked: unknown[] = [];
    const read: Read = async (query) => {
      asked.push([query.cursor, query.limit]);
      return {
        items: [delivery(String(asked.length))],
        nextCursor: `c${String(asked.length)}`,
      };
    };
    const page = await readDeliveryPage(read, { status: 'failed' }, undefined);
    expect(page.deliveries.map((entry) => entry.id)).toEqual(['1', '2', '3']);
    expect(page.nextCursor).toBe('c3');
    expect(asked).toEqual([
      [undefined, DELIVERIES_PAGE_SIZE],
      ['c1', DELIVERIES_PAGE_SIZE - 1],
      ['c2', DELIVERIES_PAGE_SIZE - 2],
    ]);
  });

  it('stops at the end of the history, and at a full page', async () => {
    let calls = 0;
    const end: Read = async () => {
      calls += 1;
      return { items: [], nextCursor: null };
    };
    expect(await readDeliveryPage(end, {}, 'c')).toEqual({
      deliveries: [],
      nextCursor: null,
    });
    expect(calls).toBe(1);
    const full: Read = async (query) => {
      calls += 1;
      return {
        items: Array.from({ length: query.limit ?? 0 }, (_, index) =>
          delivery(String(index))
        ),
        nextCursor: 'next',
      };
    };
    expect(
      (await readDeliveryPage(full, {}, undefined)).deliveries
    ).toHaveLength(DELIVERIES_PAGE_SIZE);
    expect(calls).toBe(2);
  });

  it('waits a bounded time for the answer to a test event', async () => {
    const wait = vi.fn(async () => undefined);
    const read = vi.fn<Read>(async () => ({
      items: [delivery('test')],
      nextCursor: null,
    }));
    expect(await readTestDelivery(read, 'test', undefined, wait)).toMatchObject(
      { id: 'test' }
    );
    expect(read).toHaveBeenCalledTimes(TEST_READS_MAX);
    expect(wait).toHaveBeenCalledTimes(TEST_READS_MAX - 1);
    read.mockClear();
    expect(await readTestDelivery(read, 'another', undefined, wait)).toBeNull();
    expect(read).toHaveBeenCalledTimes(1);
  });
});
