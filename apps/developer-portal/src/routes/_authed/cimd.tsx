import { Alert, Button, FormField, Input } from '@qauth-labs/ui';
import { createFileRoute, redirect, useRouter } from '@tanstack/react-router';
import type { FormEvent } from 'react';

import { CIMD_URL_MAX_LENGTH, cimdUrlOf } from '../../components/cimd-url';
import { clientErrorMessage } from '../../components/client-error';
import { validateCimdFn } from '../../server/actions/cimd';
import type {
  CimdFinding,
  CimdFindingSeverity,
  CimdValidation,
  Result,
} from '../../server/auth-server-client';

/** `/cimd`'s query: the URL to validate, when there is one. */
export interface CimdSearch {
  url?: string;
}

/**
 * Reads `/cimd`'s query: `?url=` validates that URL. Anything else, an empty
 * or a too-long URL included, is dropped, so the page opens with its form.
 */
function cimdSearch(raw: Record<string, unknown>): CimdSearch {
  const url = cimdUrlOf(raw['url']);
  return url === undefined ? {} : { url };
}

export const Route = createFileRoute('/_authed/cimd')({
  validateSearch: cimdSearch,
  loaderDeps: ({ search }) => ({ url: search.url }),
  // Validated on the server as the page loads, so a URL in the query (the
  // form sent without JavaScript, a link typed or opened from the portal)
  // opens with its findings. A link another site opened opens with the URL
  // in the form, validated once the developer presses Validate.
  loader: async ({ deps }): Promise<Result<CimdValidation> | null> => {
    if (deps.url === undefined) return null;
    const result = await validateCimdFn({ data: { url: deps.url } });
    if (!result.ok && result.error.code === 'UNAUTHENTICATED')
      throw redirect({ to: '/login' });
    return result;
  },
  component: CimdValidatorPage,
});

/**
 * The CIMD validator (#604, ADR-020 §3): a developer pastes the URL of a
 * client's Client ID Metadata Document and sees what this realm would make of
 * it, every finding grouped by severity with a hint at the fix. The portal's
 * server asks the developer API, which fetches the document as authorization
 * does and answers findings only: the page never shows the document.
 */
function CimdValidatorPage() {
  const search = Route.useSearch();
  const result = Route.useLoaderData();
  const router = useRouter();

  function submit(event: FormEvent<HTMLFormElement>) {
    // Without JavaScript the form's GET does the same: `/cimd?url=…`.
    event.preventDefault();
    const url = cimdUrlOf(new FormData(event.currentTarget).get('url'));
    void router.navigate({
      to: '/cimd',
      search: url === undefined ? {} : { url },
    });
  }

  return (
    <main className="mx-auto max-w-3xl px-6 py-10">
      <div className="mb-8">
        <h1 className="text-foreground text-3xl leading-tight">
          Validate a client metadata document
        </h1>
        <p className="text-body mt-2 text-sm">
          An MCP client can use the https URL of its Client ID Metadata Document
          (CIMD) as its <code>client_id</code>. Paste the URL to see what this
          realm would make of the document, with a hint at the fix for each
          problem. QAuth fetches it as it does when the client signs in, and
          shows only what it found, never the document.
        </p>
      </div>

      <form
        method="get"
        action="/cimd"
        onSubmit={submit}
        className="mb-8 flex flex-col gap-4"
        aria-label="Validate a client metadata document"
      >
        <FormField
          label="Document URL"
          htmlFor="cimd-url"
          helperText="The URL the client sends as client_id, such as https://app.example.com/oauth/client.json."
        >
          <Input
            // A new URL in the query fills the field anew.
            key={search.url ?? ''}
            id="cimd-url"
            name="url"
            type="text"
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            required
            maxLength={CIMD_URL_MAX_LENGTH}
            defaultValue={search.url ?? ''}
          />
        </FormField>
        <div>
          <Button type="submit">Validate</Button>
        </div>
      </form>

      {result === null || result === undefined ? null : result.ok ? (
        <ValidationResult validation={result.data} />
      ) : result.error.code === 'OPENED_FROM_ANOTHER_SITE' ? (
        <Alert variant="info" title="Not validated yet.">
          <p>{result.error.message}</p>
        </Alert>
      ) : (
        <Alert variant="error" title="The document could not be validated.">
          <p>{validatorErrorMessage(result.error)}</p>
        </Alert>
      )}
    </main>
  );
}

/** The message of a failed validation. */
function validatorErrorMessage(
  error: Parameters<typeof clientErrorMessage>[0]
): string {
  // `clientErrorMessage`'s 403 is the static-API-key gate's; here it is a
  // sign-in without the developer API's read scope.
  if (error.code === 'FORBIDDEN') {
    return 'Your sign-in does not allow validating documents. Log out and log in again.';
  }
  return clientErrorMessage(error);
}

const VERDICTS: Record<
  CimdValidation['verdict'],
  { variant: 'success' | 'error' | 'warning'; title: string; text: string }
> = {
  accepted: {
    variant: 'success',
    title: 'This realm would accept the client.',
    text: 'Authorization resolves the client from this document, unless an operator suspended it. Read any warning below: QAuth ignores what it names.',
  },
  refused: {
    variant: 'error',
    title: 'This realm would refuse the client.',
    text: 'Authorization answers invalid_client until every error below is fixed.',
  },
  unavailable: {
    variant: 'warning',
    title: 'QAuth cannot read the document now.',
    text: 'Until it can, authorization uses a valid copy it fetched earlier, if it holds one, and answers 503 otherwise. Fix what is below, or try again later.',
  },
};

const GROUPS: readonly { severity: CimdFindingSeverity; heading: string }[] = [
  { severity: 'error', heading: 'Errors' },
  { severity: 'warning', heading: 'Warnings' },
  { severity: 'info', heading: 'Notes' },
];

function ValidationResult({ validation }: { validation: CimdValidation }) {
  const verdict = VERDICTS[validation.verdict];
  return (
    <section aria-labelledby="cimd-result" className="flex flex-col gap-6">
      <h2 id="cimd-result" className="sr-only">
        Result
      </h2>
      <Alert variant={verdict.variant} title={verdict.title}>
        <p>{verdict.text}</p>
      </Alert>
      {validation.findings.length === 0 ? (
        <p className="text-body text-sm">
          No findings: the document meets every rule.
        </p>
      ) : null}
      {GROUPS.map(({ severity, heading }) => {
        const findings = validation.findings.filter(
          (finding) => finding.severity === severity
        );
        if (findings.length === 0) return null;
        const id = `cimd-${severity}`;
        return (
          <section key={severity} aria-labelledby={id}>
            <h3 id={id} className="text-foreground mb-3 text-lg">
              {`${heading} (${findings.length})`}
            </h3>
            <ul className="flex flex-col gap-3">
              {findings.map((finding, index) => (
                <FindingItem
                  key={`${finding.code}-${index}`}
                  finding={finding}
                />
              ))}
            </ul>
          </section>
        );
      })}
    </section>
  );
}

function FindingItem({ finding }: { finding: CimdFinding }) {
  return (
    <li className="border-border bg-card rounded-control border p-4">
      <p className="text-foreground text-sm">{finding.message}</p>
      <p className="text-body mt-2 text-sm">
        <span className="font-semibold">How to fix: </span>
        {finding.hint}
      </p>
      <p className="text-muted-foreground mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs">
        {finding.field === null ? null : (
          <span>
            Member: <code className="wrap-anywhere">{finding.field}</code>
          </span>
        )}
        <span>
          Code: <code>{finding.code}</code>
        </span>
      </p>
    </li>
  );
}
