import { createServerFn } from '@tanstack/react-start';

import { cimdUrlOf } from '../../components/cimd-url';
import type { CimdValidation, Result } from '../auth-server-client';
import { validateCimdHandler } from './cimd.server';

/**
 * Validate the Client ID Metadata Document at a URL against the developer's
 * realm (#604), through the developer API: the developer's access token stays
 * on the server, as for every other portal feature.
 */
export const validateCimdFn = createServerFn({ method: 'GET' })
  .validator((data: unknown): { url: string } => {
    const url =
      typeof data === 'object' && data !== null
        ? cimdUrlOf((data as { url?: unknown }).url)
        : undefined;
    if (url === undefined)
      throw new Error('Invalid input: expected { url: string }');
    return { url };
  })
  .handler(validateCimdHandler);

export type { CimdValidation, Result };
