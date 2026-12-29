import { createServerFn } from '@tanstack/react-start';

import { resourceServerInputOf } from '../../components/resource-server-form';
import type {
  CreateResourceServerInput,
  ResourceServer,
  ResourceServerListData,
  Result,
} from '../auth-server-client';
import {
  createResourceServerHandler,
  getResourceServerHandler,
  listResourceServersHandler,
} from './resource-servers.server';

/**
 * The developer's resource servers (#605, ADR-020 §3), through the developer
 * API: the developer's access token stays on the server, as for every other
 * portal feature.
 */
export const listResourceServersFn = createServerFn({ method: 'GET' }).handler(
  listResourceServersHandler
);

export const getResourceServerFn = createServerFn({ method: 'GET' })
  .validator((data: unknown): { id: string } => {
    const id =
      typeof data === 'object' && data !== null
        ? (data as { id?: unknown }).id
        : undefined;
    if (typeof id !== 'string' || id.length === 0 || id.length > 64) {
      throw new Error('Invalid input: expected { id: string }');
    }
    return { id };
  })
  .handler(getResourceServerHandler);

export const createResourceServerFn = createServerFn({ method: 'POST' })
  .validator((data: unknown): CreateResourceServerInput =>
    resourceServerInputOf(data)
  )
  .handler(createResourceServerHandler);

export type {
  CreateResourceServerInput,
  ResourceServer,
  ResourceServerListData,
  Result,
};
