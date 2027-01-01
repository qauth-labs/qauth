---
title: Reading events
description: Read a realm's events from the admin API with a cursor — the loop a reader runs, where to start, the filters, and what an expired cursor means.
sidebar:
  order: 9
lastVerified: '2026-12-31'
---

The event API reads a realm's [events](/reference/events/) in order and lets a reader carry on from
where it stopped: a SIEM, an audit archive, a job that acts on new sign-ins. It is one of the routes
of [ADR-018 §3](/reference/records/adr/018-1-0-scope-and-stability/), beside webhooks and Shared
Signals Framework streams, and it reads the same store as they do.

```http
GET /admin/v1-rc.0/realms/{realmId}/events?cursor=…&limit=…
```

It is an operation of the [admin API](/reference/admin-api/), `events.list`: it is served on the
admin listener, needs a DPoP-bound admin token with `qauth:admin:read`, and the caller's grant must
hold `events.read`, which every built-in role holds. An admin of a realm reads that realm; another
realm needs a grant on it from the operator realm, such as a
[service account](/operate/service-accounts/)'s, and a realm the caller holds no grant on is
answered 404. Like every admin call, it is audited and counted against the caller's budget of 100
calls a minute (429 beyond it, with `Retry-After`).

The admin API is experimental ([Experimental features](/reference/experimental-features/)): the
route may change in a minor release.

## The answer

```json
{
  "items": [
    {
      "id": "0193f2a4-7b1c-7d3e-9f10-2a3b4c5d6e7f",
      "type": "urn:qauth:event:user.signed_in:v1-rc.0",
      "time": "2026-12-03T05:12:44.118Z",
      "realm": "0192f1c4-1111-7000-8000-000000000001",
      "category": "user",
      "actor": { "type": "user", "id": "0192f1c4-2222-7000-8000-000000000002" },
      "subject": {
        "type": "user",
        "id": "0192f1c4-2222-7000-8000-000000000002"
      },
      "data": { "method": "password" }
    }
  ],
  "nextCursor": "v1.qLPyA52nLTfV9OlxcldN_A.sQN233ohL0b5uC9v.FTnhNCArXn4EQqIucwLwo7pq…"
}
```

- `items` are the events after the cursor, oldest first, at most `limit` of them: an integer from 1
  to 200, 50 by default. Each is the event's envelope, as [Events](/reference/events/) describes it
  and its JSON Schema (`https://docs.qauth.dev/schemas/events/envelope.json`) validates it. An admin
  event's `data` holds the diff of the change, with every secret masked as it was written.
- `nextCursor` is where to read on from. It is never `null`, unlike the cursor of a list
  ([API conventions → Paging](/reference/api-conventions/#paging)): a stream has no last page, so
  a page with no event still answers a cursor to come back to.
- The cursor is opaque. Store it as it is; never build or change one. The server encrypts it with a
  key of the realm, and its text is new on every answer: two cursors that differ may name the same
  place. It is about 240 characters long (shortened above) and
  never longer than 512, so give it that much room where you store it.

## The loop

A reader reads a page, processes its events, stores `nextCursor`, and reads again from it:

```ts
let cursor = (await state.loadCursor()) ?? 'earliest';

for (;;) {
  const response = await adminCall(
    `/admin/v1-rc.0/realms/${realmId}/events?limit=200&cursor=${encodeURIComponent(cursor)}`
  );
  if (response.status === 410) {
    // cursor_expired: retention deleted events this reader never read.
    await state.recordGap(cursor);
    cursor = 'earliest';
    continue;
  }
  if (!response.ok) throw new Error(`event read failed: ${response.status}`);

  const page = await response.json();
  for (const event of page.items) {
    if (await state.seen(event.id)) continue; // delivered at least once
    await handle(event);
    await state.markSeen(event.id);
  }
  // Store the cursor only once the page is processed: a reader that stops
  // before then reads the page again.
  cursor = page.nextCursor;
  await state.saveCursor(cursor);

  if (page.items.length === 0) await sleep(5_000); // nothing new yet
}
```

- **Delivery is at least once.** A reader that stops between processing a page and storing its
  cursor reads the page again. Each event keeps its `id` (a UUIDv7) on every read and on every
  route, a webhook's `webhook-id` included, so a reader drops an event it has seen by its id.
- **Order is final.** An event appears once every transaction that began before it has ended, so a
  page never holds an event that a later page would have to place before it, and a cursor never
  passes an event that commits later. A long transaction elsewhere in QAuth delays new events; it
  never reorders them.
- Waiting between empty pages is the reader's choice. A full page means more may be waiting: read
  again at once.
- One call looks at no more than 5,000 events after its cursor. A read without filters is never
  cut short by that, but a filtered page may hold fewer events than `limit`, or none, while more
  follow: its `nextCursor` is then the last event the call looked at. A reader that filters and is
  catching up reads again at once.

## Where to start

| `cursor`             | Starts                                                                                                            |
| -------------------- | ----------------------------------------------------------------------------------------------------------------- |
| absent or `earliest` | After the newest event deleted of the categories the read covers; at the oldest event when none has been deleted. |
| `latest`             | After every event that can be read now: the page is empty, and its `nextCursor` waits for new events.             |
| a `nextCursor`       | After the last event of the page that answered it.                                                                |

## Filters

| Query parameter | Narrows to                                                                                                                                                              |
| --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `type`          | Events of this type, such as `urn:qauth:event:user.signed_in:v1-rc.0`. Repeat it for several, up to 50.                                                                 |
| `category`      | `user` or `admin` events.                                                                                                                                               |
| `subject`       | Events about this subject: the envelope's `subject.id`.                                                                                                                 |
| `client`        | Events whose request came through this client: the envelope's `client.id`.                                                                                              |
| `actor`         | Events this actor caused: the envelope's `actor.id`, such as an account id or a `client_id`.                                                                            |
| `ip`            | Events whose request came from this IP address: the envelope's `request.ip`, compared as an address, so every spelling of an IPv6 address matches.                      |
| `target`        | Admin events about this target: an admin change's `data.target.id`, such as a realm id or a `client_id`, or the `subject.id` of an admin event such as `user.disabled`. |
| `from`          | Events whose `time` is at or after this RFC 3339 time.                                                                                                                  |
| `to`            | Events whose `time` is before this RFC 3339 time. With `from`, a range that holds `from` and not `to`.                                                                  |

Filters combine with AND. They narrow a page and never move the cursor: a cursor is a position in
the realm's whole stream, so a reader may change its filters and read on from the cursor it has.
The events a filter left out before the cursor are behind it: to read them, start again from
`earliest`.

## Event types and retention

`eventTypes.list` (`GET /admin/v1-rc.0/realms/{realmId}/event-types`) lists every event type QAuth
records, a page at a time: its type, the few readable words that say what happened (its `title`,
such as `Signed in`), when QAuth emits it, its category and its severity. The
[events reference](/reference/events/) is the same list. `eventRetention.get`
(`GET /admin/v1-rc.0/realms/{realmId}/event-retention`) answers how many days the realm keeps its
user events and its admin events, and the time of the oldest event of each it still holds: how far
back a read from `earliest` reaches. Both need `events.read`, as `events.list` does. No operation
changes or deletes an event: the admin events are the realm's append-only log, and only the
retention job deletes the oldest events.

## Refusals

| Status | Code                  | Means                                                                                               | Then                                                    |
| ------ | --------------------- | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| 400    | `invalid_cursor`      | The cursor does not parse, was changed, or another realm's read answered it.                        | Start from `earliest` or `latest`.                      |
| 400    | `validation_error`    | A query parameter is out of range, such as a `limit` above 200 or an unknown `category`.            | Fix the request.                                        |
| 404    | `not_found`           | No realm with this id that the caller holds a grant on.                                             | Check the realm id and the grant.                       |
| 410    | `cursor_expired`      | Retention has deleted an event after the cursor, of a category the read covers.                     | Start again from `earliest`, and accept the gap.        |
| 429    | `too_many_requests`   | The caller's 100 calls a minute are spent.                                                          | Wait for `Retry-After`.                                 |
| 503    | `service_unavailable` | The [signer](/operate/service-roles/#the-signer-service), which seals the cursors, does not answer. | Keep the cursor, wait for `Retry-After` and read again. |

A cursor that a release before 0.4.2 answered is shorter and not encrypted. It is read when it was
answered before the deployment's database was upgraded to 0.4.2; one answered later can be 400
`invalid_cursor`. While the deployment is being upgraded, one of its older nodes may refuse a cursor
that a newer one answered, too:
[the upgrade guide](/operate/upgrades/#the-event-apis-cursor-is-sealed) says what a reader does then.

Retention keeps user events and admin events for as long as the realm's policy says, each category
on its own ([Observability → Event retention](/operate/observability/#event-retention)). A reader that falls further behind than
that gets 410 `cursor_expired`, and its next page from `earliest` starts after the newest event
deleted of the categories it reads. A read that covers only admin events, `category=admin`, is not
expired by the deletion of user events.

Because user events go sooner (90 days by default) than admin events (365 days), a read of both
categories from `earliest` starts after the newest deleted user event, and does not return the
older admin events still kept. To read the whole admin history, read with `category=admin`.
