import {
  AdminApiError,
  type AdminClient,
  type AdminSchemas,
} from '@qauth-labs/admin';
import { isRedirect, redirect } from '@tanstack/react-router';

import { failureOf, type ListFailure } from './administration';
import { SIGNED_OUT_PATH } from './console-auth';
import {
  isSignedOut,
  loadConsoleView,
  logged,
  type RealmSummary,
  requireSignedIn,
} from './console-data';
import { errorResponse } from './error-document';
import {
  environmentPairOf,
  type ImportQuery,
  importQueryOf,
  MAX_SELECTED_PATH_LENGTH,
  MAX_SELECTED_PATHS,
  PROMOTION_SOURCE,
  realmFileName,
} from './realm-file-path';
import { currentRequest } from './request-context';
import type { StepUp, StepUpResult } from './step-up';

/**
 * THE REALM FILE SCREENS, ON THE SERVER (#707, ADR-020 fork G, ADR-019
 * Decision 11, ADR-018 §5): the console's side of the admin API's realm file
 * (`urn:qauth:realm-file:v1-rc.0`).
 *
 * - **Export.** `GET /realm-file/download` answers the realm's file as the
 *   admin API exports it (`realms.export`), a download: the realm's policies
 *   with no secret value, the clients its operator manages, its scope
 *   catalog, roles and groups. Hosts, keys, users and ids are in no realm file.
 * - **The dry run.** `POST /actions/realm-import` with `plan` asks the admin
 *   API for the import's plan (`realms.imports.plan`): every change, which way
 *   it moves, its class and what it needs, and the digest its approval binds
 *   to. It applies nothing. A file the admin API refuses is answered with each
 *   issue it named (a section the format does not have, named), never quoting
 *   a value.
 * - **The apply.** The same route with `apply` runs `realms.imports.apply`
 *   through the step-up function, naming the digest of the plan the page
 *   showed, in the body and as `If-Match`. Importing is no privilege of its
 *   own (ADR-019 Decision 11): the admin API authorizes each change as the
 *   operation it equals, a plan with a security change takes the passkey
 *   approval, bound to the request and so to the digest, and a plan with
 *   writes alone runs at once. A plan that moved since the page's dry run is
 *   refused (`409 plan_changed`), and nothing is applied: the page plans again,
 *   and the new plan needs a new approval.
 * - **A promotion.** The import screen with `?source=sandbox` plans, on the
 *   server as the page loads, the import of the realm's paired sandbox into
 *   it: every value that describes the sandbox's environment is withheld until
 *   the admin selects it, one by one (`?select=`).
 *
 * The route runs these two operations and no other: it is no proxy to the
 * admin API.
 */

/** The plan of an import, as the admin API answers it. */
export type ImportPlan = AdminSchemas.AdminImportPlan;

/** One member of a file or a source the admin API refused, under its JSON Pointer. */
export interface ImportIssue {
  readonly pointer: string;
  readonly message: string;
}

/** What the dry run answers the page. */
export type PlanResult =
  | { readonly kind: 'plan'; readonly plan: ImportPlan }
  /** The admin API refused the file or the source (422): each member at fault, and why. */
  | {
      readonly kind: 'invalid';
      readonly issues: readonly ImportIssue[];
      readonly traceId: string | null;
    }
  | Extract<
      StepUpResult,
      { readonly kind: 'refused' | 'signedOut' | 'signInAgain' }
    >;

/** Where an import's configuration comes from: a file the admin picked, or the paired sandbox. */
export type ImportSourceInput =
  | { readonly file: Readonly<Record<string, unknown>> }
  | {
      readonly source: {
        readonly type: typeof PROMOTION_SOURCE;
        readonly realmId: string;
        readonly select: readonly string[];
      };
    };

/** What the page asks the import route. */
export type RealmImportInput =
  | ({
      readonly action: 'plan';
      readonly realmId: string;
      readonly prune: boolean;
    } & ImportSourceInput)
  | ({
      readonly action: 'apply';
      readonly realmId: string;
      readonly prune: boolean;
      /** The digest of the plan the page showed: the apply applies that plan or nothing. */
      readonly planDigest: string;
      /** The admin's note to the approvers, as the step-up function takes one. */
      readonly reason?: string;
    } & ImportSourceInput);

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The longest note to the approvers, as the step-up function takes it. */
const MAX_REASON_LENGTH = 500;

/** A plan digest: SHA-256, base64url, unpadded, as the admin API takes it. */
const PLAN_DIGEST = /^[A-Za-z0-9_-]{43}$/;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The source of an import request, checked, or `undefined`. */
function sourceOf(
  input: Record<string, unknown>
): ImportSourceInput | undefined {
  const { file, source } = input;
  if ((file === undefined) === (source === undefined)) return undefined;
  if (file !== undefined) return isRecord(file) ? { file } : undefined;
  if (!isRecord(source) || source['type'] !== PROMOTION_SOURCE)
    return undefined;
  const { realmId, select = [] } = source;
  if (typeof realmId !== 'string' || !UUID.test(realmId)) return undefined;
  if (
    !Array.isArray(select) ||
    select.length > MAX_SELECTED_PATHS ||
    !select.every(
      (path) =>
        typeof path === 'string' &&
        path.startsWith('/') &&
        path.length <= MAX_SELECTED_PATH_LENGTH
    )
  ) {
    return undefined;
  }
  return {
    source: { type: PROMOTION_SOURCE, realmId, select: select as string[] },
  };
}

/** The input the import route takes, checked: `undefined` for anything else. */
export function realmImportInputOf(
  value: unknown
): RealmImportInput | undefined {
  if (!isRecord(value)) return undefined;
  const { action, realmId, prune = false, planDigest, reason } = value;
  if (action !== 'plan' && action !== 'apply') return undefined;
  if (
    typeof realmId !== 'string' ||
    !UUID.test(realmId) ||
    typeof prune !== 'boolean'
  ) {
    return undefined;
  }
  const source = sourceOf(value);
  if (source === undefined) return undefined;
  if (action === 'plan') return { action, realmId, prune, ...source };
  if (typeof planDigest !== 'string' || !PLAN_DIGEST.test(planDigest))
    return undefined;
  if (
    reason !== undefined &&
    (typeof reason !== 'string' || reason.length > MAX_REASON_LENGTH)
  ) {
    return undefined;
  }
  return {
    action,
    realmId,
    prune,
    planDigest,
    ...(reason === undefined ? {} : { reason }),
    ...source,
  };
}

/** The body member that names where the import's configuration comes from. */
const sourceBody = (input: ImportSourceInput) =>
  'file' in input
    ? { file: input.file }
    : {
        source: {
          type: input.source.type,
          realmId: input.source.realmId,
          // Left out, none is promoted: the admin API's default, said once.
          ...(input.source.select.length === 0
            ? {}
            : { select: [...input.source.select] }),
        },
      };

/** The dry run's answer to an error of the admin API, or `undefined` when it is no refusal of its. */
function planRefusal(error: unknown): PlanResult | undefined {
  if (!(error instanceof AdminApiError)) return undefined;
  if (error.status === 422) {
    return {
      kind: 'invalid',
      issues: error.errors.map(({ pointer, message }) => ({
        pointer,
        message,
      })),
      traceId: error.traceId ?? null,
    };
  }
  if (error.status === 401) return { kind: 'signedOut' };
  return {
    kind: 'refused',
    status: error.status,
    code: error.code ?? 'unknown',
    ...(error.traceId === undefined ? {} : { traceId: error.traceId }),
  };
}

/** Ask the admin API for the plan of an import: the dry run, which applies nothing. */
export async function planImport(
  admin: AdminClient,
  input: Extract<RealmImportInput, { readonly action: 'plan' }>
): Promise<PlanResult> {
  try {
    const answer = await admin.realms.imports.plan({
      path: { realmId: input.realmId },
      body: {
        mode: 'dry-run',
        prune: input.prune,
        ...sourceBody(input),
      } as AdminSchemas.AdminRealmImportRequestInput,
    });
    return { kind: 'plan', plan: answer.data };
  } catch (error) {
    const refusal = planRefusal(error);
    if (refusal === undefined) throw error;
    return refusal;
  }
}

/**
 * Run the import route's `input` for the admin `owner` names: the dry run, or the apply through
 * the step-up function (`stepUp`), which waits for the approval of a plan with a security change
 * and runs one with writes alone at once. `returnTo` is the page a new sign-in comes back to.
 */
export async function runRealmImport(
  admin: AdminClient,
  owner: string,
  input: RealmImportInput,
  returnTo: string,
  stepUp: StepUp
): Promise<PlanResult | StepUpResult> {
  if (input.action === 'plan') return planImport(admin, input);
  return stepUp.run(
    admin,
    owner,
    {
      action: 'start',
      operation: 'realms.imports.apply',
      ...(input.reason === undefined ? {} : { reason: input.reason }),
      request: {
        path: { realmId: input.realmId },
        // The plan the page showed, quoted as an entity-tag: a request naming another is refused.
        headers: { 'if-match': `"${input.planDigest}"` },
        body: {
          mode: 'apply',
          prune: input.prune,
          planDigest: input.planDigest,
          ...sourceBody(input),
        },
      },
    },
    returnTo
  );
}

/** Whether the browser made `request` from the console's own pages, or the admin typed it. */
function fromOwnPagesOrTyped(request: Request): boolean {
  const site = request.headers.get('sec-fetch-site');
  return site === 'same-origin' || site === 'none';
}

const seeOther = (location: string) =>
  new Response(null, {
    status: 303,
    headers: { location, 'cache-control': 'no-store' },
  });

/**
 * Answer `GET /realm-file/download`: the file of the realm the pages act on (`?realm=`), as the
 * admin API exports it (`realms.export`), a JSON download named `<realm>.realm.json`, `no-store`.
 * It holds no secret value: the admin API writes none into a realm file. Served only to a request
 * the browser made from the console's own pages or the admin typed (`Sec-Fetch-Site`), as an
 * account's export is (`user-export.ts`); a realm the admin may not export gets the not-found page.
 */
export async function answerRealmFileDownload(
  request: Request,
  traceId: string,
  locale: string
): Promise<Response> {
  if (!fromOwnPagesOrTyped(request)) {
    return new Response('Forbidden.', {
      status: 403,
      headers: {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
      },
    });
  }
  try {
    const view = await loadConsoleView();
    const { admin } = await requireSignedIn();
    const answer = await admin.realms.export({
      path: { realmId: view.selected.id },
    });
    return new Response(`${JSON.stringify(answer.data, null, 2)}\n`, {
      status: 200,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'content-disposition': `attachment; filename="${realmFileName(view.selected.name)}"`,
        'cache-control': 'no-store',
      },
    });
  } catch (error) {
    if (isRedirect(error) || isSignedOut(error))
      return seeOther(SIGNED_OUT_PATH);
    if (
      error instanceof AdminApiError &&
      (error.status === 403 || error.status === 404)
    ) {
      return errorResponse('not-found', 404, traceId, locale);
    }
    // A realm holding a value no realm file can hold (422) exports nothing: the page says so.
    logged(error, 'the console could not read the realm file');
    return errorResponse('unavailable', 502, traceId, locale);
  }
}

/** The promotion the import screen shows, planned as the page loads. */
export type PromotionView =
  | {
      readonly kind: 'plan';
      readonly plan: ImportPlan;
      /** The paired sandbox the plan promotes. */
      readonly sandbox: RealmSummary;
    }
  /** The admin API refused the promotion: a selection the sandbox no longer offers, among them. */
  | {
      readonly kind: 'invalid';
      readonly issues: readonly ImportIssue[];
      readonly sandbox: RealmSummary;
      readonly traceId: string | null;
    }
  /** The realm has no paired sandbox the admin may pick, or is a sandbox itself. */
  | { readonly kind: 'no-sandbox' }
  | ListFailure;

/** What the import screen loads. */
export interface RealmFileImportView {
  /** The realm the import targets: the one the pages act on. */
  readonly realm: RealmSummary;
  /** What its address asks: a promotion, the prune flag and the values selected. */
  readonly query: ImportQuery;
  /** The promotion, planned, when the address asks for one; `null` for a file. */
  readonly promotion: PromotionView | null;
}

/**
 * The import screen of the realm the pages act on. With `?source=sandbox` it plans the promotion of
 * the realm's paired sandbox (`realms.imports.plan` with the sandbox as its source), each value
 * the address selects promoted and every other value that describes the sandbox's environment
 * withheld; a file's plan is the page's to ask for, once the admin picked one.
 */
export async function loadRealmFileImport(): Promise<RealmFileImportView> {
  const view = await loadConsoleView();
  const { url, fetchSite } = currentRequest();
  const query = importQueryOf(url?.searchParams ?? new URLSearchParams(), {
    fromOwnPage: fetchSite === 'same-origin',
  });
  const realm = view.selected;
  if (!query.promotion) return { realm, query, promotion: null };
  const pair = environmentPairOf(view);
  if (pair === null || pair.current !== 'live') {
    return { realm, query, promotion: { kind: 'no-sandbox' } };
  }
  const { admin } = await requireSignedIn();
  try {
    const answer = await planImport(admin, {
      action: 'plan',
      realmId: realm.id,
      prune: query.prune,
      source: {
        type: PROMOTION_SOURCE,
        realmId: pair.sandbox.id,
        select: query.select,
      },
    });
    switch (answer.kind) {
      case 'plan':
        return {
          realm,
          query,
          promotion: { kind: 'plan', plan: answer.plan, sandbox: pair.sandbox },
        };
      case 'invalid':
        return {
          realm,
          query,
          promotion: {
            kind: 'invalid',
            issues: answer.issues,
            sandbox: pair.sandbox,
            traceId: answer.traceId,
          },
        };
      case 'signedOut':
        throw redirect({ to: SIGNED_OUT_PATH });
      default:
        return {
          realm,
          query,
          promotion:
            answer.kind === 'refused' &&
            (answer.status === 403 || answer.status === 404)
              ? { kind: 'refused' }
              : {
                  kind: 'failed',
                  traceId:
                    answer.kind === 'refused' ? (answer.traceId ?? null) : null,
                },
        };
    }
  } catch (error) {
    if (isRedirect(error)) throw error;
    return {
      realm,
      query,
      promotion: failureOf(error, 'the console could not plan the promotion'),
    };
  }
}
