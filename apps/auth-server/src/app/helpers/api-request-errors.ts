/**
 * The refusals of the account and developer APIs' list and update conventions
 * (#506, #524), each answered as a problem document
 * (`api-conventions/error-classes.ts`).
 *
 * Kept free of imports so the error registry, and with it the error handler,
 * can load them without loading a route.
 */

/**
 * A list's `cursor` that does not parse, or that another list issued: `400`,
 * the `invalid_cursor` problem document. A cursor is opaque, so the message
 * says nothing about its form.
 */
export class InvalidCursorError extends Error {
  readonly statusCode = 400;
  readonly code = 'INVALID_CURSOR';

  constructor(message = 'The cursor is not one this list issued.') {
    super(message);
    this.name = 'InvalidCursorError';
  }
}

/**
 * A cursor of an event stream that is older than the events still kept
 * (#539): retention has deleted an event after it, so reading on would skip
 * it. Answered as the `cursor_expired` problem document (410). The reader
 * reads again from `earliest` and accepts the gap.
 */
export class CursorExpiredError extends Error {
  readonly statusCode = 410;
  readonly code = 'CURSOR_EXPIRED';

  constructor(
    message = 'An event after the cursor has been deleted. Read again from earliest.'
  ) {
    super(message);
    this.name = 'CursorExpiredError';
  }
}

/** One field of a merged update that fails the resource's schema. */
export interface UnprocessableField {
  /** An RFC 6901 JSON Pointer into the merged representation, such as `/client_name`. */
  readonly pointer: string;
  readonly message: string;
  /** Why, for a program, where the refusal has a closed list of reasons (a profile value's). */
  readonly reason?: string;
}

/**
 * A JSON Merge Patch (RFC 7396) that parses, but whose merged result fails the
 * resource's schema: `422`, the `unprocessable_content` problem document, whose
 * `errors` name each failing field.
 */
export class UnprocessableContentError extends Error {
  readonly fields: readonly UnprocessableField[];
  readonly statusCode = 422;
  readonly code = 'UNPROCESSABLE_CONTENT';

  constructor(
    fields: readonly UnprocessableField[],
    message = 'The merged result is not a valid representation of the resource.'
  ) {
    super(message);
    this.fields = fields;
    this.name = 'UnprocessableContentError';
  }
}

/**
 * A realm policy update that would give a sandbox realm the `development`
 * environment ceiling (ADR-019 Decision 11, issue #554): `422`, the
 * `sandbox_ceiling` problem document, whose `errors` name the ceiling's
 * field. A sandbox's ceiling is `staging` or stricter, so the developer
 * portal's flow test console works there and nothing laxer does.
 */
export class SandboxCeilingError extends Error {
  readonly statusCode = 422;
  readonly code = 'SANDBOX_CEILING';
  readonly fields: readonly UnprocessableField[] = [
    {
      pointer: '/posture/maxEnvironmentLaxity',
      message:
        'posture.maxEnvironmentLaxity of a sandbox realm is staging or production',
    },
  ];

  constructor(
    message = "A sandbox realm's environment ceiling is staging or production, never development."
  ) {
    super(message);
    this.name = 'SandboxCeilingError';
  }
}

/**
 * A `PATCH` body sent as another media type than
 * `application/merge-patch+json`: `415`, the `unsupported_media_type` problem
 * document. An update of the account and developer APIs is a JSON Merge
 * Patch (RFC 7396), and nothing else.
 */
export class UnsupportedMediaTypeError extends Error {
  readonly statusCode = 415;
  readonly code = 'UNSUPPORTED_MEDIA_TYPE';

  constructor(
    message = 'An update is a JSON Merge Patch, sent as application/merge-patch+json.'
  ) {
    super(message);
    this.name = 'UnsupportedMediaTypeError';
  }
}
