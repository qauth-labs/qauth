import { createServerFn } from '@tanstack/react-start';

import { tokenOf } from '../../components/search-query';
import {
  type InspectionAnswer,
  inspectTokenHandler,
} from './token-inspector.server';

/**
 * Inspect a token a realm issued to one of the developer's clients (#607),
 * through the developer API. A POST, so the token travels in the request's
 * body: it is never in a URL, and it is not stored, logged or answered. The
 * validator's error names no part of the input.
 */
export const inspectTokenFn = createServerFn({ method: 'POST' })
  .validator((data: unknown): { token: string } => {
    const token =
      typeof data === 'object' && data !== null
        ? tokenOf((data as { token?: unknown }).token)
        : undefined;
    if (token === undefined)
      throw new Error('Invalid input: expected { token: string }');
    return { token };
  })
  .handler(inspectTokenHandler);

export type { InspectionAnswer };
