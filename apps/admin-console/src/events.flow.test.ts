import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import {
  ALAN_DISABLED_EVENT_ID,
  CLIENT_CHANGE_EVENT_ID,
  GRACE_SIGNED_IN_EVENT_ID,
  POLICY_CHANGE_EVENT_ID,
} from './testing/fake-events';
import {
  type AdminFailureOptions,
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import { flowAnswer } from './testing/flow-answer';
import { createSignedInApp } from './testing/signed-in';

/**
 * WHAT THE CONSOLE'S SERVER ANSWERS ON THE TWO EVENT VIEWERS (graphs/flows/admin/events), signed in to the fake
 * operator realm: each page an address can ask for, and a read the admin API refuses. The pages as a browser draws
 * them are replayed by the flow's binding.yaml, and the admin API's own answers are walked by
 * apps/auth-server/src/app/admin-events.flow.integration.test.ts.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');
const { walk } = flowWalks('admin/events');

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text.replaceAll('&', '&amp;').replaceAll("'", '&#x27;');
/** The events the page's table links to, in order. */
const listed = (html: string) =>
  [...html.matchAll(/[?&;]event=([0-9a-f-]{36})"/g)].map(([, id]) => id);
const openOn = (html: string) => /data-event-drawer="([^"]*)"/.exec(html)?.[1];

const ADMIN_EVENTS = [
  POLICY_CHANGE_EVENT_ID,
  ALAN_DISABLED_EVENT_ID,
  CLIENT_CHANGE_EVENT_ID,
];
/** A place before events the retention deleted, as the fake realm writes one. */
const LOST_CURSOR = Buffer.from(
  JSON.stringify({ r: OPERATOR_REALM_ID, i: -1 })
).toString('base64url');

/** The whole list of admin events, with nothing in the address, as an admin who may read them. */
const PLAIN = {
  operation: 'list',
  token: 'valid',
  caller: 'viewer',
  query: 'valid',
  cursor: 'plain',
  typeCursor: 'issued',
  category: 'admin',
  filters: 'none',
  kept: 'some',
  answer: 'events',
  drawer: 'closed',
  page: 'oldest',
};

interface Page {
  readonly what: string;
  readonly given?: Readonly<Record<string, string>>;
  readonly path: string;
  /** What the admin API does not answer. */
  readonly fails?: AdminFailureOptions;
  readonly events: readonly string[];
  readonly ends: string;
  readonly says?: readonly string[];
  readonly lists?: readonly string[];
  /** The event its drawer is open on; '' for a drawer that says the event is not here. */
  readonly drawer?: string;
}

// outside replay: the replay takes the shortest way to each exit, and a page of later events has no address of its own
describe('admin.events, as the server answers it', () => {
  it.each<Page>([
    {
      what: 'lists the admin events',
      path: '/admin-events',
      events: ['DONE', 'DONE'],
      ends: 'events_page.listed',
      lists: ADMIN_EVENTS,
    },
    {
      what: 'lists them by their raw types when their titles cannot be read',
      path: '/admin-events',
      fails: { route: 'GET event-types', status: 503 },
      events: ['FAIL.unread', 'DONE'],
      ends: 'events_page.listed',
      lists: ADMIN_EVENTS,
    },
    {
      what: 'says no event matches',
      given: { filters: 'valid', answer: 'none' },
      path: '/admin-events?target=nothing-here',
      events: ['DONE', 'DONE'],
      ends: 'events_page.none_on_page',
      says: [en.t('admin.events.empty.later')],
    },
    {
      what: 'marks a filter the admin API would refuse, and reads no event',
      given: { filters: 'refused' },
      path: '/admin-events?from=yesterday',
      events: ['DONE'],
      ends: 'events_page.filter_refused',
      says: [
        en.t('admin.events.invalid.day'),
        en.t('admin.events.empty.invalid'),
      ],
    },
    {
      what: 'says what QAuth records in a realm that holds none yet',
      given: { kept: 'none', answer: 'none' },
      path: `/admin-events?realm=${TENANT_REALM_ID}`,
      events: ['DONE', 'DONE'],
      ends: 'events_page.nothing_yet',
      says: [en.t('admin.events.empty.admin.heading')],
    },
    {
      what: 'opens an event of the page',
      given: { drawer: 'onPage' },
      path: `/admin-events?event=${CLIENT_CHANGE_EVENT_ID}`,
      events: ['DONE', 'DONE'],
      ends: 'events_page.event_open',
      lists: ADMIN_EVENTS,
      drawer: CLIENT_CHANGE_EVENT_ID,
    },
    {
      what: 'says an event of the other viewer is not on the page',
      given: { drawer: 'notOnPage' },
      path: `/admin-events?event=${GRACE_SIGNED_IN_EVENT_ID}`,
      events: ['DONE', 'DONE'],
      ends: 'events_page.event_not_on_page',
      says: [en.t('admin.events.detail.missing')],
      lists: ADMIN_EVENTS,
      drawer: '',
    },
    {
      what: 'says why it cannot read on from its place',
      given: { page: 'later' },
      path: `/admin-events?cursor=${LOST_CURSOR}`,
      events: ['DONE', 'FAIL.cursorLost'],
      ends: 'events_page.cursor_lost',
      says: [
        en.t('admin.events.empty.cursor-expired'),
        en.t('admin.events.first-page'),
      ],
    },
    {
      what: 'says the role does not let the admin read them',
      path: '/admin-events',
      fails: { route: 'GET events', status: 403, code: 'forbidden' },
      events: ['DONE', 'FAIL.refused'],
      ends: 'events_page.refused',
      says: [en.t('admin.events.refused')],
    },
    {
      what: 'says the admin API could not answer',
      path: '/admin-events',
      fails: { route: 'GET events', status: 503 },
      events: ['DONE', 'FAIL.failed'],
      ends: 'events_page.failed',
      says: [en.t('admin.administration.failed')],
    },
    {
      what: 'sends an admin whose session ended before the types are read to the signed-out page',
      path: '/admin-events',
      fails: { route: 'GET event-types', status: 401, code: 'unauthorized' },
      events: ['FAIL.signedOut'],
      ends: 'sign_in_required.session_ended',
    },
    {
      what: 'sends an admin whose session ended before the events are read to the signed-out page',
      path: '/admin-events',
      fails: { route: 'GET events', status: 401, code: 'unauthorized' },
      events: ['DONE', 'FAIL.signedOut'],
      ends: 'sign_in_required.session_ended',
    },
  ])(
    '$what',
    ({ given, path, fails, events, ends, says = [], lists = [], drawer }) =>
      walk(
        {
          given: { ...PLAIN, ...given },
          events: ['OPEN_PAGE', ...events],
          ends,
        },
        async () => {
          const { browser, realm } = await createSignedInApp();
          await browser.signIn();
          if (fails !== undefined) realm.failAdminApi('this read fails', fails);
          const answer = await flowAnswer(await browser.fetch(path));
          const html = String(answer.body);
          for (const words of says) expect(html).toContain(escaped(words));
          expect(listed(html)).toEqual(lists);
          expect(openOn(html)).toBe(drawer);
          if (lists.length > 0) {
            const titled = !events.includes('FAIL.unread');
            expect(html.includes('>Account disabled</a>')).toBe(titled);
          }
          return answer;
        }
      )
  );
});
