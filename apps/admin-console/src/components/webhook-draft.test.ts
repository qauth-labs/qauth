import type { AdminSchemas } from '@qauth-labs/admin';
import { describe, expect, it } from 'vitest';

import {
  eventsDirection,
  eventsOf,
  NEW_WEBHOOK,
  refusedFieldOf,
  trimmedWebhook,
  webhookCreateBodyOf,
  type WebhookDraft,
  webhookDraftOf,
  webhookPatchOf,
  webhookProblems,
} from './webhook-draft';

/**
 * WHAT THE FORM OF A WEBHOOK SENDS (#1509): which fields are wrong, the categories the picked event
 * types need, that a patch names only what changed, and which way a change of the events moves.
 */

const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';
const SIGNED_OUT = 'urn:qauth:event:user.signed_out:v1-rc.0';
const CHANGE = 'urn:qauth:event:admin.change_applied:v1-rc.0';
const RETIRED = 'urn:qauth:event:user.retired:v1-rc.0';

const type = (
  name: string,
  category: 'user' | 'admin'
): AdminSchemas.AdminEventType => ({
  type: name,
  title: name,
  description: name,
  category,
  severity: 'info',
});
const CATALOG = [
  type(SIGNED_IN, 'user'),
  type(SIGNED_OUT, 'user'),
  type(CHANGE, 'admin'),
];

const webhook = (
  fields: Partial<AdminSchemas.AdminWebhookSubscription> = {}
): AdminSchemas.AdminWebhookSubscription => ({
  id: 'f8000000-0000-4000-8000-000000000001',
  url: 'https://hooks.example/qauth',
  description: 'Security monitoring',
  eventTypes: [SIGNED_IN],
  categories: ['user'],
  enabled: true,
  disabledReason: null,
  previousSecretExpiresAt: null,
  failures: { consecutive: 0, total: 0, lastFailureAt: null },
  createdBy: null,
  version: 1,
  createdAt: '2026-12-01T00:00:00.000Z',
  updatedAt: '2026-12-01T00:00:00.000Z',
  ...fields,
});

const draft = (fields: Partial<WebhookDraft> = {}): WebhookDraft => ({
  ...NEW_WEBHOOK,
  url: 'https://hooks.example/qauth',
  types: [SIGNED_IN],
  ...fields,
});

describe('what is wrong with the form', () => {
  it('takes a destination, and an event type or a category', () => {
    expect(webhookProblems(draft())).toEqual({});
    expect(
      webhookProblems(draft({ every: true, categories: ['admin'], types: [] }))
    ).toEqual({});
  });

  it('refuses a destination the admin API would, before any approval', () => {
    for (const url of [
      '',
      'hooks.example',
      'http://hooks.example/',
      'https://user:secret@hooks.example/',
      'https://hooks.example/#part',
      `https://hooks.example/${'a'.repeat(2048)}`,
    ]) {
      expect(webhookProblems(draft({ url })), url).toEqual({ url: 'url' });
    }
  });

  it('asks for something to send, and a description on one line', () => {
    expect(webhookProblems(draft({ types: [] }))).toEqual({ events: 'types' });
    expect(webhookProblems(draft({ every: true, categories: [] }))).toEqual({
      events: 'categories',
    });
    expect(webhookProblems(draft({ description: 'two\nlines' }))).toEqual({
      description: 'description',
    });
    expect(webhookProblems(draft({ description: 'a'.repeat(501) }))).toEqual({
      description: 'description',
    });
  });

  it('puts a refusal on the field its pointer names', () => {
    expect(refusedFieldOf('/url')).toBe('url');
    expect(refusedFieldOf('/description')).toBe('description');
    expect(refusedFieldOf('/eventTypes/3')).toBe('events');
    expect(refusedFieldOf('/categories/0')).toBe('events');
    expect(refusedFieldOf('')).toBeNull();
    expect(refusedFieldOf('/enabled')).toBeNull();
  });
});

describe('what a new webhook sends', () => {
  it('names the categories of the picked types, and the destination as it is stored', () => {
    expect(
      webhookCreateBodyOf(
        trimmedWebhook(
          draft({
            url: ' https://HOOKS.example/a/../qauth ',
            types: [CHANGE, SIGNED_IN],
          })
        ),
        CATALOG
      )
    ).toEqual({
      url: 'https://hooks.example/qauth',
      eventTypes: [CHANGE, SIGNED_IN],
      categories: ['user', 'admin'],
      enabled: true,
    });
  });

  it('names every event of the ticked categories, whatever types were picked before', () => {
    expect(
      webhookCreateBodyOf(
        draft({
          every: true,
          categories: ['admin'],
          description: 'Audit',
          enabled: false,
        }),
        CATALOG
      )
    ).toEqual({
      url: 'https://hooks.example/qauth',
      description: 'Audit',
      eventTypes: 'all',
      categories: ['admin'],
      enabled: false,
    });
  });
});

describe('what a change sends', () => {
  it('is nothing for a form nobody changed', () => {
    for (const held of [
      webhook(),
      webhook({
        eventTypes: 'all',
        categories: ['admin', 'user'],
        description: null,
      }),
      // Wider categories than its types need: nobody asked to narrow them.
      webhook({ categories: ['user', 'admin'] }),
      webhook({ eventTypes: [RETIRED] }),
    ]) {
      expect(webhookPatchOf(held, webhookDraftOf(held), CATALOG)).toEqual({});
    }
  });

  it('names only what changed', () => {
    const held = webhook();
    const before = webhookDraftOf(held);
    expect(
      webhookPatchOf(held, { ...before, enabled: false }, CATALOG)
    ).toEqual({
      enabled: false,
    });
    expect(
      webhookPatchOf(held, { ...before, description: '' }, CATALOG)
    ).toEqual({
      description: null,
    });
    expect(
      webhookPatchOf(held, { ...before, url: 'https://other.example' }, CATALOG)
    ).toEqual({
      url: 'https://other.example/',
    });
    expect(
      webhookPatchOf(
        held,
        { ...before, types: [SIGNED_IN, SIGNED_OUT] },
        CATALOG
      )
    ).toEqual({
      eventTypes: [SIGNED_IN, SIGNED_OUT],
    });
    expect(
      webhookPatchOf(held, { ...before, types: [SIGNED_IN, CHANGE] }, CATALOG)
    ).toEqual({
      eventTypes: [SIGNED_IN, CHANGE],
      categories: ['user', 'admin'],
    });
  });

  it('moves between every event and picked ones', () => {
    const every = webhook({ eventTypes: 'all', categories: ['user', 'admin'] });
    expect(
      webhookPatchOf(
        every,
        { ...webhookDraftOf(every), every: false, types: [CHANGE] },
        CATALOG
      )
    ).toEqual({ eventTypes: [CHANGE], categories: ['admin'] });
    expect(
      webhookPatchOf(
        every,
        { ...webhookDraftOf(every), categories: ['user'] },
        CATALOG
      )
    ).toEqual({ categories: ['user'] });
    const picked = webhook();
    expect(
      webhookPatchOf(
        picked,
        { ...webhookDraftOf(picked), every: true },
        CATALOG
      )
    ).toEqual({
      eventTypes: 'all',
    });
  });

  it('keeps the stored categories when the catalog cannot say a type’s', () => {
    const held = webhook({
      eventTypes: [SIGNED_IN, CHANGE],
      categories: ['user', 'admin'],
    });
    expect(
      webhookPatchOf(
        held,
        { ...webhookDraftOf(held), types: [SIGNED_IN] },
        null
      )
    ).toEqual({
      eventTypes: [SIGNED_IN],
    });
    expect(
      eventsOf(draft({ types: [RETIRED] }), CATALOG, ['admin']).categories
    ).toEqual(['admin']);
  });
});

describe('which way a change of the events moves', () => {
  const picked = (...types: string[]) => ({
    eventTypes: types,
    categories: ['user'] as const,
  });
  const every = (...categories: ('user' | 'admin')[]) => ({
    eventTypes: 'all' as const,
    categories,
  });

  it('tightens only when no event is sent that was not', () => {
    expect(
      eventsDirection(picked(SIGNED_IN, SIGNED_OUT), picked(SIGNED_IN), CATALOG)
    ).toBe('tightening');
    expect(eventsDirection(every('user'), picked(SIGNED_IN), CATALOG)).toBe(
      'tightening'
    );
    expect(
      eventsDirection(every('user', 'admin'), every('admin'), CATALOG)
    ).toBe('tightening');
  });

  it('loosens for one more type, a swap, or every type to come', () => {
    expect(
      eventsDirection(picked(SIGNED_IN), picked(SIGNED_OUT), CATALOG)
    ).toBe('loosening');
    expect(
      eventsDirection(picked(SIGNED_IN, SIGNED_OUT), every('user'), CATALOG)
    ).toBe('loosening');
    expect(eventsDirection(every('user'), picked(SIGNED_IN), null)).toBe(
      'loosening'
    );
  });
});
