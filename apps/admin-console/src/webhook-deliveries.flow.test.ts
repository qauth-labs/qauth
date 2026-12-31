import {
  flowWalks,
  type WalkEvent,
} from '@qauth-labs/shared-testing/flow-walk';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import {
  type AdminFailureOptions,
  OPERATOR_REALM_ID,
} from './testing/fake-operator-realm';
import { MONITORING_WEBHOOK_ID } from './testing/fake-webhooks';
import { flowAnswer } from './testing/flow-answer';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * WHAT THE CONSOLE'S SERVER ANSWERS ON THE DELIVERIES TAB OF A WEBHOOK (graphs/flows/admin/webhook-deliveries), signed in
 * to the fake operator realm: the history as it is narrowed and paged, the answer to a test event, and a read the admin
 * API refuses. The tab's links and its form are followed as the page writes them, so they are the server's too. A
 * delivery sent again is replayed in a browser, by the flow's binding.yaml.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');
const TAB = '?tab=deliveries';
const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';

const decoded = (text: string) => text.replaceAll('&amp;', '&');
/** Where the page's link called `name` goes. */
function linkOf(html: string, name: string): string {
  const links = [...html.matchAll(/<a [^>]*href="([^"]*)"[^>]*>([^<]*)<\/a>/g)];
  const found = links.find(([, , text]) => text === name)?.[1];
  if (found === undefined) throw new Error(`the page has no link ${name}`);
  return decoded(found);
}
/** Where the filters' form goes with what an admin chose in it. */
function filtered(html: string, chosen: Record<string, string>): string {
  const form = /<form[^>]*role="search"[^>]*>.*?<\/form>/s.exec(html)?.[0];
  const action = /action="([^"]*)"/.exec(form ?? '')?.[1];
  if (form === undefined || action === undefined)
    throw new Error('the page has no filters');
  const hidden = [
    ...form.matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)"/g),
  ].map(([, name = '', value = '']) => [name, value] as [string, string]);
  const query = new URLSearchParams([...hidden, ...Object.entries(chosen)]);
  return `${action}?${query.toString()}`;
}
const deliveriesOn = (html: string) =>
  [...html.matchAll(/data-delivery="([^"]*)"/g)].map(([, id]) => id);
const answerOn = (html: string) => /data-test-answer="([^"]*)"/.exec(html)?.[1];

afterEach(() => {
  vi.useRealTimers();
});

async function signedIn() {
  const { browser, realm } = await createSignedInApp();
  await browser.signIn();
  const csrf = csrfValue(
    TEST_SESSION_SECRET,
    browser.cookies.get('__Host-qauth-session') ?? ''
  );
  const post = async (body: Record<string, unknown>) =>
    (
      await browser.fetch('/actions/step-up', {
        method: 'POST',
        headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
        body: JSON.stringify({ csrf, returnTo: '/webhooks', ...body }),
      })
    ).json() as Promise<Record<string, unknown>>;
  /** Runs `operation` with its approval given, and answers what the admin API did. */
  const run = async (operation: string, request: Record<string, unknown>) => {
    const started = await post({ action: 'start', operation, request });
    const { approvalId } = started['approval'] as { approvalId: string };
    realm.decide(approvalId, 'approved');
    const done = await post({ action: 'continue', approvalId });
    expect(done, JSON.stringify(done)).toMatchObject({ kind: 'done' });
    return done['data'] as Record<string, string>;
  };
  const page = async (path: string) => (await browser.fetch(path)).text();
  return { browser, realm, run, page };
}

const at = (subscriptionId: string) => ({
  path: { realmId: OPERATOR_REALM_ID, subscriptionId },
});

/** The admin API's page of 25 deliveries, one more test event than it holds, and the newest of them. */
async function slowWebhook(run: Awaited<ReturnType<typeof signedIn>>['run']) {
  const { id = '' } = await run('webhooks.create', {
    path: { realmId: OPERATOR_REALM_ID },
    body: {
      url: 'https://slow.example.com/hooks',
      eventTypes: [SIGNED_IN],
      categories: ['user'],
      enabled: true,
    },
  });
  let eventId = '';
  for (let sent = 0; sent < 26; sent += 1)
    ({ eventId = '' } = await run('webhooks.test', at(id)));
  return { id, eventId };
}

/** Waits for `page` with the pauses of its server skipped. */
async function withNoPause<T>(page: Promise<T>): Promise<T> {
  vi.useFakeTimers({ toFake: ['setTimeout'] });
  let settled = false;
  const answer = page.finally(() => (settled = true));
  while (!settled) {
    await vi.advanceTimersByTimeAsync(1_000);
    await new Promise((next) => setImmediate(next));
  }
  vi.useRealTimers();
  return answer;
}

const { walk } = flowWalks('admin/webhook-deliveries');
/** What the page says in words, once the test saw it say so. */
const saw = (outcome: string) => ({ body: { outcome } });

const history = (
  found: 'some' | 'none',
  more: boolean,
  delivery: 'finished' | 'pending'
) => ({ found, more, delivery });
const then = (event: string, is: Record<string, string | boolean>) =>
  ({ event, then: is }) satisfies WalkEvent;

// outside replay: the replay takes the shortest way to each exit, from a history with no filter, page or test event
describe('admin.webhook-deliveries, as the server answers it', () => {
  it('waits for a test event, looks again, and narrows and pages the history', () =>
    walk(
      {
        given: {
          test: 'sent',
          answer: 'waiting',
          ...history('some', true, 'pending'),
        },
        events: [
          'DONE',
          'DONE',
          then('LOOK_AGAIN', {
            answer: 'delivered',
            ...history('some', true, 'finished'),
          }),
          'DONE',
          'DONE',
          then('FILTER', history('none', false, 'finished')),
          'DONE',
          then('CLEAR', history('some', true, 'finished')),
          'DONE',
          then('OLDER', history('some', false, 'finished')),
          'DONE',
          then('NEWEST', history('some', true, 'finished')),
          'DONE',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      async () => {
        const { run, page } = await signedIn();
        const { id, eventId } = await slowWebhook(run);

        const waiting = await withNoPause(
          page(`/webhooks/${id}${TAB}&test=${eventId}`)
        );
        expect(answerOn(waiting)).toBe('pending');
        expect(waiting).toContain(en.t('admin.webhooks.test.waiting'));
        expect(deliveriesOn(waiting)).toHaveLength(25);

        const again = await withNoPause(
          page(linkOf(waiting, en.t('admin.webhooks.test.again')))
        );
        expect(answerOn(again)).toBe('delivered');
        expect(again).toContain(en.t('admin.webhooks.test.delivered'));

        const failed = await page(
          filtered(again, { result: 'failed', type: '' })
        );
        expect(answerOn(failed)).toBeUndefined();
        expect(deliveriesOn(failed)).toEqual([]);
        expect(failed).toContain(en.t('admin.webhooks.deliveries.no-match'));

        const every = await page(
          linkOf(failed, en.t('admin.webhooks.filter.clear'))
        );
        const newest = deliveriesOn(every);
        expect(newest).toHaveLength(25);
        const older = await page(
          linkOf(every, en.t('admin.webhooks.deliveries.older'))
        );
        const oldest = deliveriesOn(older);
        expect(oldest).toHaveLength(1);
        expect(newest).not.toContain(oldest[0]);
        expect(older).not.toContain(en.t('admin.webhooks.deliveries.older'));

        const back = await page(
          linkOf(older, en.t('admin.webhooks.deliveries.newest'))
        );
        expect(deliveriesOn(back)).toEqual(newest);

        const settings = await page(
          linkOf(back, en.t('admin.webhooks.tab.settings'))
        );
        expect(settings).toContain('data-tab="settings"');
        return saw('left');
      }
    ));

  it('says a cursor is lost and leads back to the newest', () =>
    walk(
      {
        given: {
          answer: 'missing',
          place: 'older',
          ...history('some', false, 'finished'),
        },
        events: [
          'FAIL.cursorLost',
          then('NEWEST', history('some', false, 'finished')),
          'DONE',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      async () => {
        const { page } = await signedIn();
        const lost = await page(
          `/webhooks/${MONITORING_WEBHOOK_ID}${TAB}&cursor=nowhere`
        );
        expect(lost).toContain(en.t('admin.webhooks.deliveries.cursor-lost'));
        expect(deliveriesOn(lost)).toEqual([]);

        const newest = await page(
          linkOf(lost, en.t('admin.webhooks.deliveries.newest'))
        );
        expect(deliveriesOn(newest)).toHaveLength(3);

        const list = await page(linkOf(newest, en.t('admin.webhooks.back')));
        expect(list).toContain(`href="/webhooks/${MONITORING_WEBHOOK_ID}"`);
        return saw('left');
      }
    ));

  /** The tab, once the admin API answers its reads of the deliveries with `fails`; after a test event with `test`. */
  async function openedFailing(fails: AdminFailureOptions, test: boolean) {
    const { browser, realm } = await signedIn();
    realm.failAdminApi('the deliveries fail', {
      route: `GET webhooks/${MONITORING_WEBHOOK_ID}/deliveries`,
      ...fails,
    });
    return browser.fetch(
      `/webhooks/${MONITORING_WEBHOOK_ID}${TAB}${test ? `&test=${crypto.randomUUID()}` : ''}`
    );
  }
  const unread = {
    answer: 'missing',
    ...history('none', false, 'finished'),
  };

  it('says the history could not be read when the admin API is down, and that it holds no test event', () =>
    walk(
      {
        given: { test: 'sent', ...unread },
        events: ['FAIL.unread', 'FAIL.failed'],
        ends: 'historyFailed',
      },
      async () => {
        const html = await (await openedFailing({ status: 503 }, true)).text();
        expect(html).toContain(en.t('admin.administration.failed'));
        expect(html).toContain('data-tab="deliveries"');
        expect(answerOn(html)).toBe('missing');
        expect(deliveriesOn(html)).toEqual([]);
        return saw('historyFailed');
      }
    ));

  it.each([
    { read: 'the delivery of a test event', test: true },
    { read: 'the history', test: false },
  ])('sends an admin whose session ended to sign in: $read', ({ test }) =>
    walk(
      {
        given: { test: test ? 'sent' : 'none', ...unread },
        events: ['FAIL.signedOut'],
        ends: 'sign_in_required.session_ended',
      },
      async () =>
        flowAnswer(
          await openedFailing({ status: 401, code: 'unauthorized' }, test)
        )
    )
  );
});
