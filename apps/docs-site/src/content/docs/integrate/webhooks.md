---
title: Receiving webhooks
description: What a QAuth webhook delivery carries, how to verify its signature with the standardwebhooks library or plain OpenSSL, and how retries, rotation and the delivery history work.
sidebar:
  order: 10
lastVerified: '2026-12-09'
---

A webhook subscription sends a realm's [events](/reference/events/) to an `https` URL as they
happen: one `POST` per event, signed in the [Standard Webhooks](https://www.standardwebhooks.com/)
format, so any of its libraries verifies it. It is one of the routes of
[ADR-018 §3](/reference/records/adr/018-1-0-scope-and-stability/), beside the
[event API](/integrate/reading-events/) and Shared Signals Framework streams, and it reads the same
store as they do.

An admin creates the subscription on the **Webhooks** page of the admin console, or through the
[admin API](/reference/admin-api/#webhook-subscriptions) (`webhooks.create`): its URL, the categories
and event types it receives, and its signing secret, which is shown once. The console sends a test
event, shows what your endpoint answered, and lists every delivery. The admin API is experimental
([Experimental features](/reference/experimental-features/)): the routes may change in a minor
release.

A realm holds at most 50 subscriptions, disabled ones among them: to add one more, delete one.

## A delivery

```http
POST /hooks/qauth HTTP/1.1
Host: receiver.example.com
Content-Type: application/json
User-Agent: qauth-egress
webhook-id: 0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a42
webhook-timestamp: 1761125400
webhook-signature: v1,K5oZfzN95Z9UVu1EsfQmfVNQhnkZ2pj9o9NDN/H/pI4=

{"id":"0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a42","type":"urn:qauth:event:user.signed_in:v1-rc.0",…}
```

| Header              | What it holds                                                                                                                                                 |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `webhook-id`        | The event's id, a UUIDv7: the same as the body's `id`, and the same on every retry and every redelivery. Drop an event you have seen by it.                   |
| `webhook-timestamp` | When this attempt was signed, in Unix seconds. Each attempt has its own.                                                                                      |
| `webhook-signature` | `v1,` and the base64 of HMAC-SHA256 over `<webhook-id>.<webhook-timestamp>.<body>`, keyed by the secret. During a rotation, two such values, space-separated. |

The body is the event's [envelope](/reference/events/#the-envelope) as JSON, in UTF-8: the same
members the event API returns. The signature covers these exact bytes. Verify the body as it
arrived, before any JSON parser touches it: parsing it and serializing it again changes the bytes,
and the signature no longer matches.

## Verifying with the standardwebhooks library

The secret is the `whsec_` value that was shown once, when the subscription was created or its secret
rotated. The library takes it as it is.

```ts
import { Webhook, WebhookVerificationError } from 'standardwebhooks';

const webhook = new Webhook(process.env.QAUTH_WEBHOOK_SECRET!); // whsec_…

// `rawBody` is the request body as received, a string or a Buffer.
export function receive(
  rawBody: string | Buffer,
  headers: Record<string, string>
) {
  try {
    // Throws unless one signature matches and the timestamp is within five minutes.
    return webhook.verify(rawBody, headers);
  } catch (error) {
    if (error instanceof WebhookVerificationError) return undefined; // answer 400
    throw error;
  }
}
```

`verify` checks the three headers, refuses a timestamp more than five minutes old or ahead, and
accepts the message when any one `v1` signature in the header matches, so a rotation needs no
change on the receiver. It returns the parsed body. Answer a `2xx` once the event is stored; do
the work after that.

## Verifying with plain OpenSSL

The key is the secret's part after `whsec_`, base64-decoded. With the body saved exactly as it
arrived:

```sh
secret='whsec_…'                         # the subscription's secret
id='0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a42' # webhook-id
timestamp='1761125400'                   # webhook-timestamp

key=$(printf '%s' "${secret#whsec_}" | base64 -d | od -An -v -tx1 | tr -d ' \n')
expected=$({ printf '%s.%s.' "$id" "$timestamp"; cat body.json; } |
  openssl dgst -sha256 -mac HMAC -macopt "hexkey:$key" -binary | base64)
echo "v1,$expected"
```

The delivery is genuine when `v1,$expected` is one of the space-separated values of
`webhook-signature`. Compare in constant time in code, and refuse a `webhook-timestamp` far from
your own clock: Standard Webhooks libraries take five minutes either way. The reference vectors in
`test-vectors/webhooks/signature.json` give a secret, an id, a timestamp, a body and the signature
they make, to check an implementation against.

## Retries

A delivery succeeds when the receiver answers `2xx` within 10 seconds (5 seconds to connect).
Anything else fails the attempt: another status, a redirect (QAuth does not follow one: point the
subscription at the final URL), an answer over 64 KiB, no answer in time or a network error. A failed
attempt is retried with a growing delay, from `EVENT_DELIVERY_RETRY_INITIAL_DELAY` (30 seconds)
up to `EVENT_DELIVERY_RETRY_MAX_DELAY` (6 hours), until `EVENT_DELIVERY_MAX_ATTEMPTS` (12) attempts
have run ([Configuration](/operate/configuration/)). Each retry carries the same `webhook-id`, a new
`webhook-timestamp` and a new signature. Events may arrive out of order and, rarely, more than
once: order them by the envelope's `time` and drop duplicates by `webhook-id`.

Every attempt resolves the URL's host again and passes the egress client's checks: a host that now
resolves to a private, loopback or link-local address is not called, unless the deployment's
allowlist names it, and the attempt fails with the class `destination_blocked`.

When `WEBHOOK_DISABLE_AFTER_FAILURES` events in a row (10 by default) have failed for good, after
every attempt, QAuth disables the subscription: its `disabledReason` becomes
`consecutive_failures`, and it records the admin event
[`webhook.subscription_disabled`](/reference/events/#webhooksubscription_disabled-v1-rc0). A
disabled subscription receives nothing until an admin enables it again (`webhooks.update`). A
delivered event resets the count. What counts is how the last attempt failed: a status other than
`2xx`, a refused address, a redirect, no answer in time (`destination_timeout`), a network error or
an answer over 64 KiB. A failure QAuth knows to be its own does not count: the subscription is gone
or disabled, the attempt ran past the delivery role's own deadline (`timeout`), the egress client
had no room, or it refuses the URL's form. A fetch process of QAuth's egress client that fails
during an attempt is reported as a network error, and counts.

## Rotating the secret

`webhooks.rotateSecret`, or **Make a new secret** on the webhook's page in the admin console, answers
a new secret once. Until the overlap the request named ends (24 hours by default), every delivery
carries two signatures, one by each secret, in `webhook-signature`. Configure the receiver with the
new secret within the overlap; a library that accepts any matching signature needs nothing else.

## The delivery history and redelivery

The **Deliveries** tab of a webhook's page in the admin console shows the history, filters it by
result and event type, and sends a finished delivery again. The admin API serves the same:

`GET /admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}/deliveries` (`webhooks.deliveries.list`,
`webhooks.read`) lists the subscription's deliveries, newest first, each with its event's type
(`eventType`) and its latest attempts: when it ran, its result, the HTTP status, the error class of
a failure and at most the first 256 characters of the answer. It never shows a signature, a secret
or a whole answer. A delivery lives as long as its event, under the realm's event retention.

`status` (`pending`, `delivered` or `failed`) and `eventType`, which may be repeated, narrow the
list. One call looks at no more than 5000 deliveries, so a narrowed page may hold fewer than
`limit`, or none, and still name a `nextCursor`: read on until it is `null`. `webhooks.list` and
`webhooks.get` show where the newest delivery stands, as `lastDelivery`.

`POST /admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}/deliveries/{deliveryId}/redeliver`
(`webhooks.deliveries.redeliver`, a security operation with `webhooks.security` and an approval)
sends a finished delivery again, with the same `webhook-id`, on the whole retry schedule. A
delivery that is still pending, and a disabled subscription, are refused with 409.

`POST /admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}/test` (`webhooks.test`) queues a
`webhook.test` event, with no data, for one subscription: the quickest way to check that a
receiver gets and verifies deliveries.
