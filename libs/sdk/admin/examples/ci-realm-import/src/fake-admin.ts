/**
 * A stand-in for QAuth in the example's test: the operator realm's discovery
 * document and token endpoint, and the admin API's realm import and
 * approvals. It answers the client's `fetch`, so the test needs no server.
 * It does not verify proofs: the SDK's own tests do that against a stricter
 * fake, and its integration test against the auth server.
 */
export const ISSUER = 'https://auth.example.com';
export const ADMIN_URL = 'https://admin.example.com';
export const REALM_ID = '0199f2b4-0000-7000-8000-00000000a001';
export const WORKLOAD_TOKEN = 'workload-token-from-the-ci-platform';
const TOKEN_ENDPOINT = `${ISSUER}/oauth/token`;
const PREFIX = `/admin/v1-rc.0/realms/${REALM_ID}`;
const DIGEST = 'sha256:2f1c0a7e';

export interface FakeAdmin {
  readonly fetch: (url: string, init: RequestInit) => Promise<Response>;
  /** Every request: method and URL. */
  readonly requests: string[];
  /** How many times the import was applied. */
  readonly applied: () => number;
  /** A human approves the approval filed last, after the job has read it `reads` times. */
  approveAfter(reads: number): void;
}

const problem = (status: number, code: string) =>
  new Response(
    JSON.stringify({ status, code, title: code, trace_id: 'trace-example-1' }),
    {
      status,
      headers: { 'content-type': 'application/problem+json' },
    }
  );

/** A secret the stand-in answers for the client it creates. */
export const CLIENT_SECRET = 'client-secret-shown-once';

/** `secretClient`: the file creates a client that authenticates with a secret. */
export function createFakeAdmin({ secretClient = false } = {}): FakeAdmin {
  const requests: string[] = [];
  let applied = 0;
  let approval: { id: string; status: string; reads: number } | undefined;
  let approveAfterReads = Number.POSITIVE_INFINITY;

  const approvalBody = () => ({
    id: approval?.id,
    realmId: REALM_ID,
    status: approval?.status,
    operation: 'realms.imports.apply',
    approvalUrl: `${ISSUER}/approvals/${REALM_ID}/${approval?.id}`,
    expiresAt: '2026-12-15T09:05:00.000Z',
  });

  return {
    requests,
    applied: () => applied,
    approveAfter(reads) {
      approveAfterReads = reads;
    },
    async fetch(url, init) {
      const method = init.method ?? 'GET';
      requests.push(`${method} ${url}`);
      const headers = new Headers(init.headers);
      if (url === `${ISSUER}/.well-known/openid-configuration`) {
        return Response.json({
          issuer: ISSUER,
          token_endpoint: TOKEN_ENDPOINT,
        });
      }
      if (url === TOKEN_ENDPOINT) {
        const form = new URLSearchParams(
          typeof init.body === 'string' ? init.body : ''
        );
        if (
          headers.get('dpop') === null ||
          form.get('subject_token') !== WORKLOAD_TOKEN
        ) {
          return Response.json({ error: 'invalid_request' }, { status: 400 });
        }
        return Response.json({
          access_token: 'admin-token',
          token_type: 'DPoP',
          expires_in: 300,
        });
      }
      if (
        !headers.get('authorization')?.startsWith('DPoP ') ||
        headers.get('dpop') === null
      ) {
        return problem(401, 'invalid_access_token');
      }
      const path = new URL(url).pathname;
      if (method === 'POST' && path === `${PREFIX}/imports`) {
        return Response.json({
          realmId: REALM_ID,
          digest: DIGEST,
          class: 'security',
          approvalRequired: true,
          changes: [
            {
              section: 'clients',
              key: 'ci-deployer',
              path: '',
              op: 'create',
              class: 'security',
              needsSecret: secretClient,
            },
          ],
        });
      }
      if (method === 'POST' && path === `${PREFIX}/imports/apply`) {
        if (
          approval?.status !== 'approved' ||
          headers.get('qauth-approval') !== approval.id
        ) {
          return problem(403, 'approval_required');
        }
        if (headers.get('if-match') !== `"${DIGEST}"`)
          return problem(412, 'precondition_failed');
        approval.status = 'consumed';
        applied += 1;
        return Response.json({
          realmId: REALM_ID,
          digest: DIGEST,
          createdClientSecrets: secretClient
            ? [
                {
                  id: 'client-1',
                  client_id: 'ci-deployer',
                  clientSecret: CLIENT_SECRET,
                },
              ]
            : [],
        });
      }
      if (method === 'POST' && path === `${PREFIX}/approvals`) {
        approval = {
          id: '0199f2b4-0000-7000-8000-00000000b001',
          status: 'pending',
          reads: 0,
        };
        return Response.json(approvalBody(), { status: 201 });
      }
      if (
        method === 'GET' &&
        approval !== undefined &&
        path === `${PREFIX}/approvals/${approval.id}`
      ) {
        approval.reads += 1;
        if (approval.reads >= approveAfterReads) approval.status = 'approved';
        return Response.json(approvalBody());
      }
      return problem(404, 'not_found');
    },
  };
}
