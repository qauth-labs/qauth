import { Alert, CopyField } from '@qauth-labs/ui';

import { decodeToken, numericDate, TIME_CLAIMS } from './jwt-decode';

/** The members of a token response the console shows as tokens, in order. */
const TOKEN_MEMBERS: readonly {
  readonly member: string;
  readonly label: string;
}[] = [
  { member: 'access_token', label: 'access token' },
  { member: 'id_token', label: 'ID token' },
  { member: 'refresh_token', label: 'refresh token' },
];

/** A JSON object as the page shows it: two-space indents, and each NumericDate as a time too. */
function shown(
  object: Readonly<Record<string, unknown>>,
  times: boolean
): string {
  const text = JSON.stringify(object, null, 2);
  if (!times) return text;
  const notes = TIME_CLAIMS.flatMap((claim) => {
    const date = numericDate(object[claim]);
    return date === undefined ? [] : [`${claim}: ${date}`];
  });
  return notes.length === 0 ? text : `${text}\n\n${notes.join('\n')}`;
}

/**
 * One test token of a run (#715): the token itself with a copy button, and,
 * when it is a JWT, its header and claims, decoded here in the browser. The
 * signature is not checked: the page says what the token holds, not that it
 * is genuine.
 */
export function FlowTestToken({
  label,
  token,
}: {
  label: string;
  token: string;
}) {
  const decoded = decodeToken(token);
  return (
    <section aria-label={`Test token: ${label}`} className="space-y-3">
      <h3 className="text-foreground text-base font-medium">
        <span className="rounded-control bg-warning-surface text-warning me-2 px-2 py-0.5 text-xs font-semibold tracking-wide uppercase">
          Test token
        </span>
        {label.charAt(0).toUpperCase() + label.slice(1)}
      </h3>
      <CopyField label={label} value={token} />
      {decoded.kind === 'jws' ? (
        <>
          <CopyField
            label={`${label} header`}
            value={shown(decoded.header, false)}
            multiline
          />
          <CopyField
            label={`${label} claims`}
            value={shown(decoded.payload, true)}
            multiline
          />
        </>
      ) : decoded.kind === 'jwe' ? (
        <>
          <p className="text-body text-sm">
            This token is encrypted (a JWE): only its header can be read here.
          </p>
          <CopyField
            label={`${label} header`}
            value={shown(decoded.header, false)}
            multiline
          />
        </>
      ) : (
        <p className="text-body text-sm">
          This token is not a JWT, so there is nothing to decode: only the realm
          can read it.
        </p>
      )}
    </section>
  );
}

/**
 * The token response of a run (#715), shown once: each token decoded in the
 * browser, labelled as a test token, and the response's other members. The
 * page holds it until it is left or the run starts over; the portal's server
 * kept none of it.
 */
export function FlowTestResponse({
  response,
}: {
  response: Readonly<Record<string, string | number | boolean>>;
}) {
  const others = Object.entries(response).filter(
    ([member]) => !TOKEN_MEMBERS.some((token) => token.member === member)
  );
  return (
    <div className="space-y-6">
      <Alert variant="warning" title="These are test tokens.">
        They are real tokens of your client, issued for this run. Decoding
        happens in your browser and checks no signature. Keep them out of
        anything you share, and revoke the refresh token from the client’s page
        when you are done.
      </Alert>
      <CopyField
        label="token response"
        value={JSON.stringify(Object.fromEntries(others), null, 2)}
        multiline
      />
      {TOKEN_MEMBERS.map(({ member, label }) => {
        const value = response[member];
        return typeof value === 'string' ? (
          <FlowTestToken key={member} label={label} token={value} />
        ) : null;
      })}
    </div>
  );
}
