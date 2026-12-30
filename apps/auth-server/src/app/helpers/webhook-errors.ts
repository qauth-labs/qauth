/**
 * The refusals of the admin API's webhook subscription operations (issue
 * #537), answered as a problem document (`api-conventions/error-classes.ts`).
 *
 * Kept free of imports so the error registry, and with it the error handler,
 * can load it without loading a route.
 */

/**
 * A test event or a redelivery for a subscription that is disabled: nothing
 * would be sent, so nothing is queued. `409`, the `conflict` problem
 * document.
 */
export class WebhookSubscriptionDisabledError extends Error {
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  /** @param then - What to do once it is enabled again. */
  constructor(then = 'send the test event') {
    super(`The webhook subscription is disabled: enable it, then ${then}`);
    this.name = 'WebhookSubscriptionDisabledError';
  }
}

/**
 * A redelivery of a delivery that has not finished: it is still being
 * delivered, on its retry schedule (#538). `409`, the `conflict` problem
 * document.
 */
export class WebhookDeliveryPendingError extends Error {
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor() {
    super(
      'The delivery has not finished: it is still being sent on its retry schedule'
    );
    this.name = 'WebhookDeliveryPendingError';
  }
}
