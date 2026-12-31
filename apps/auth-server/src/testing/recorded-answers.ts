import { decodeProtectedHeader } from 'jose';

/**
 * TEST SUPPORT — an answer of the token or introspection endpoint as text that
 * two runs of the same server write alike (#1660): the status, the body, and
 * the decoded header and payload of each token in it.
 *
 * The texts are compared as text, never as objects: a member that is added, one
 * that is gone and a changed order all show. So nothing here parses a text and
 * writes it again. A value that differs on every run is replaced where it
 * stands by a placeholder that says which value it was and of which form
 * (`"jti":"<uuid>"`, `"iat":<epoch seconds>`). A value that no longer has its
 * form is left as it is, and so fails the comparison.
 */

/** A response, as far as it is recorded. */
export interface Answer {
  readonly status: number;
  /** The body as sent. */
  readonly body: string;
}

/** Text to replace, and by what: a value one run knows, such as the user's id. */
export type Placeholder = readonly [found: string | RegExp, shown: string];

const UUID = '[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}';
const EPOCH_SECONDS = '[0-9]{10}';

/** The members whose value differs on every run: the form of its JSON, and what is shown. */
const VOLATILE_MEMBERS: readonly (readonly [
  member: string,
  form: string,
  shown: string,
])[] = [
  ['jti', `"${UUID}"`, '"<uuid>"'],
  ['sid', `"${UUID}"`, '"<uuid>"'],
  ['iat', EPOCH_SECONDS, '<epoch seconds>'],
  ['auth_time', EPOCH_SECONDS, '<epoch seconds>'],
  ['kid', '"[\\w-]{43}"', '"<JWK thumbprint>"'],
  ['refresh_token', '"[0-9a-f]{64}"', '"<64 hex digits>"'],
  ['access_token', '"[\\w-]+(?:\\.[\\w-]+){2}"', '"<JWS, below>"'],
  ['id_token', '"[\\w-]+(?:\\.[\\w-]+){2}"', '"<JWS, below>"'],
];

/** The members of a response that hold a token. */
const TOKEN_MEMBERS = ['access_token', 'id_token'] as const;

/** `text`, JSON as the server wrote it, with a placeholder for each value of this run. */
function withPlaceholders(
  text: string,
  placeholders: readonly Placeholder[]
): string {
  let shown = text;
  for (const [found, by] of placeholders)
    shown = shown.replaceAll(found, () => by);
  // How long it lives says more than that it ends, so `exp` is shown from `iat`.
  const issuedAt = /"iat":([0-9]{10})[,}]/.exec(text)?.[1];
  if (issuedAt !== undefined) {
    shown = shown.replace(
      /"exp":([0-9]{10})(?=[,}])/,
      (_, exp: string) => `"exp":<iat + ${Number(exp) - Number(issuedAt)}>`
    );
  }
  for (const [member, form, by] of VOLATILE_MEMBERS) {
    shown = shown.replace(
      new RegExp(`"${member}":${form}(?=[,}])`),
      () => `"${member}":${by}`
    );
  }
  return shown;
}

/** One segment of a compact JWS, decoded: the JSON text the server signed. */
function segment(token: string, index: 0 | 1): string {
  return Buffer.from(token.split('.')[index] ?? '', 'base64url').toString();
}

/**
 * `answer` as text, one line each: the status, the body, and the header and
 * payload of each token in the body.
 */
export function recordedAnswer(
  answer: Answer,
  placeholders: readonly Placeholder[]
): string {
  const lines = [
    `status ${answer.status}`,
    `body ${withPlaceholders(answer.body, placeholders)}`,
  ];
  const body = JSON.parse(answer.body) as Record<string, unknown>;
  for (const member of TOKEN_MEMBERS) {
    const token = body[member];
    if (typeof token !== 'string') continue;
    // Refuses a value that is no JWS, which would be recorded as noise.
    decodeProtectedHeader(token);
    lines.push(
      `${member} header ${withPlaceholders(segment(token, 0), placeholders)}`,
      `${member} payload ${withPlaceholders(segment(token, 1), placeholders)}`
    );
  }
  return lines.join('\n');
}

/**
 * `answer` with the payload of its access token changed by `edit`, as a server
 * that signs another payload would answer.
 */
export function withAccessTokenPayload(
  answer: Answer,
  edit: (payload: string) => string
): Answer {
  const token = String(
    (JSON.parse(answer.body) as Record<string, unknown>)['access_token']
  );
  const [header, , signature] = token.split('.');
  const payload = Buffer.from(edit(segment(token, 1))).toString('base64url');
  return {
    ...answer,
    body: answer.body.replace(token, `${header}.${payload}.${signature}`),
  };
}

/** Recorded texts as one file: `preamble`, then a section per name. */
export function recordingFile(
  preamble: readonly string[],
  texts: ReadonlyMap<string, string>
): string {
  return [
    ...preamble.map((line) => (line === '' ? '#' : `# ${line}`)),
    ...[...texts].flatMap(([name, text]) => ['', `## ${name}`, text]),
    '',
  ].join('\n');
}

/** The recorded texts of a {@link recordingFile}, by name. */
export function recordedTexts(file: string): Map<string, string> {
  return new Map(
    file
      .split(/^## /m)
      .slice(1)
      .map((section) => {
        const end = section.indexOf('\n');
        return [section.slice(0, end), section.slice(end + 1).trimEnd()];
      })
  );
}
