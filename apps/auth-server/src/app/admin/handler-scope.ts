import { AsyncLocalStorage } from 'node:async_hooks';

import { getEventType } from '@qauth-labs/shared-events';
import type { FastifyInstance } from 'fastify';

/**
 * WHERE AN ADMIN HANDLER REACHES THE DATABASE (#517, the second point of the
 * #887 review).
 *
 * The handler of an admin route runs inside the transaction its audit row
 * commits in, and holds that one connection of the shared pool for its whole
 * run. A repository call that does not pass it, `adminTransaction(request)`,
 * takes a second connection, so enough admin calls at once could exhaust the
 * pool the public listener serves from, and commits on its own, outside the
 * audited transaction. The pipeline runs each handler in a scope that holds
 * its transaction ({@link runInAdminHandler}), and the admin listener's
 * `repositories` ({@link adminHandlerRepositories}) refuse, inside that scope,
 * every call that does not pass it: the call throws, so the handler fails, its
 * transaction rolls back, and the call is `failed`.
 *
 * The handler may not wait on another host either, while it holds that
 * connection: the admin listener's `egress` ({@link adminHandlerEgress})
 * refuses every call inside the scope. What needs one runs before the
 * transaction, in the operation's state read or a `preHandler` of its route.
 *
 * Outside a handler, in the stages before it and the audit row after it, both
 * work as everywhere else.
 *
 * The same view of the repositories knows whether the handler wrote an event
 * of the category `admin` itself ({@link wroteAdminEvent}), so the pipeline
 * writes no second one for the same change (#1841).
 */

type Repositories = FastifyInstance['repositories'];
type Egress = FastifyInstance['egress'];

/** The transaction of the admin handler that runs, in its async context. */
const handlerTransactions = new AsyncLocalStorage<object>();

/**
 * Run `run`, the handler of an admin route, in the scope of `transaction`:
 * the scope ends when `run` returns, and the promise it returns keeps it until
 * it settles.
 */
export function runInAdminHandler<T>(transaction: object, run: () => T): T {
  return handlerTransactions.run(transaction, run);
}

/** The transactions of admin handlers that wrote an event of the category `admin`. */
const adminEventWriters = new WeakSet<object>();

/**
 * Whether the handler that ran in `transaction` wrote an event of the category
 * `admin` itself, through the admin listener's repositories.
 */
export function wroteAdminEvent(transaction: object): boolean {
  return adminEventWriters.has(transaction);
}

/** Whether the call of the event store `method` with `args` writes an event of the category `admin`. */
function writesAdminEvent(method: string, args: readonly unknown[]): boolean {
  if (method === 'emitAdminEvent') return true;
  if (method !== 'emit') return false;
  const type = (args[1] as { type?: unknown } | undefined)?.type;
  return typeof type === 'string' && getEventType(type)?.category === 'admin';
}

/** `written`, an event being written in `transaction`, noted once it is. */
async function notingAdminEvent(
  transaction: object,
  written: unknown
): Promise<unknown> {
  const id = await written;
  adminEventWriters.add(transaction);
  return id;
}

/**
 * The repositories of the admin listener: `repositories`, each method of
 * which refuses, inside an admin handler, a call that does not pass the
 * handler's transaction among its arguments. A savepoint of it is another
 * transaction, so it is refused too. Each method runs on its own repository,
 * so a repository's calls to its own methods are not checked again. A
 * repository is read from `repositories` when it is first used, so one this
 * process does not load still fails as it does there.
 */
export function adminHandlerRepositories(
  repositories: Repositories
): Repositories {
  const views = new WeakMap<object, object>();
  return new Proxy(repositories, {
    get(target, property, receiver) {
      const repository: unknown = Reflect.get(target, property, receiver);
      if (typeof repository !== 'object' || repository === null)
        return repository;
      let view = views.get(repository);
      if (view === undefined) {
        view = guardedRepository(String(property), repository);
        views.set(repository, view);
      }
      return view;
    },
  });
}

/** The egress client of the admin listener: `egress`, which refuses every call inside an admin handler. */
export function adminHandlerEgress(egress: Egress): Egress {
  const outsideHandlers = (method: string): void => {
    if (handlerTransactions.getStore() !== undefined) {
      throw new Error(
        `An admin handler waits on no other host while it holds its transaction: egress.${method} was called inside it, not in a state read or a preHandler`
      );
    }
  };
  return {
    ...egress,
    request: async (...args) => {
      outsideHandlers('request');
      return egress.request(...args);
    },
    validateDestination: async (...args) => {
      outsideHandlers('validateDestination');
      return egress.validateDestination(...args);
    },
  };
}

/** `repository`, whose methods refuse a call without the handler's transaction. */
function guardedRepository(name: string, repository: object): object {
  const methods = new WeakMap<
    (...args: unknown[]) => unknown,
    (...args: unknown[]) => unknown
  >();
  return new Proxy(repository, {
    get(target, property) {
      const value: unknown = Reflect.get(target, property, target);
      if (typeof value !== 'function') return value;
      const method = value as (...args: unknown[]) => unknown;
      let guarded = methods.get(method);
      if (guarded === undefined) {
        guarded = function guardedRepositoryCall(...args: unknown[]): unknown {
          const transaction = handlerTransactions.getStore();
          if (transaction !== undefined && !args.includes(transaction)) {
            throw new Error(
              `An admin handler reaches the database only through adminTransaction(request): repositories.${name}.${String(property)} was called without it`
            );
          }
          const result: unknown = Reflect.apply(method, target, args);
          return transaction !== undefined &&
            name === 'events' &&
            writesAdminEvent(String(property), args)
            ? notingAdminEvent(transaction, result)
            : result;
        };
        methods.set(method, guarded);
      }
      return guarded;
    },
  });
}
