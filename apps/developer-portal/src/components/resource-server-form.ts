import type { CreateResourceServerInput } from '../server/auth-server-client';

/**
 * The rules of the resource server form (#605), shared by the page and the
 * server function that checks its input. The auth server decides; these
 * catch what the form can, and fence off an unbounded payload. The limits
 * are the developer API's (`PROTECTED_RESOURCE_LIMITS` of the shared
 * validation rules).
 */

/** The longest resource indicator the developer API takes. */
export const RESOURCE_MAX_LENGTH = 2048;
/** The longest name. */
export const RESOURCE_SERVER_NAME_MAX_LENGTH = 200;
/** The most scopes one resource server defines. */
export const RESOURCE_SERVER_SCOPES_MAX = 64;
/** The longest scope value. */
export const SCOPE_MAX_LENGTH = 128;
/** The longest consent text. */
export const SCOPE_TEXT_MAX_LENGTH = 280;

/** Thrown for input the form refuses: its message is shown as it is. */
export class ResourceServerInputError extends Error {}

/**
 * The scopes of the form's text: one per line, the scope, then a space and
 * the words a user is asked to allow, in English. A blank line is skipped.
 *
 * @throws ResourceServerInputError naming the first line it cannot read
 */
export function scopesOfLines(
  text: string
): CreateResourceServerInput['scopes'] {
  const lines = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (lines.length === 0) {
    throw new ResourceServerInputError('List one scope at least.');
  }
  if (lines.length > RESOURCE_SERVER_SCOPES_MAX) {
    throw new ResourceServerInputError(
      `A resource server defines at most ${RESOURCE_SERVER_SCOPES_MAX} scopes.`
    );
  }
  return lines.map((line, index) => {
    const space = line.search(/\s/);
    const scope = space === -1 ? line : line.slice(0, space);
    const text = space === -1 ? '' : line.slice(space).trim();
    if (text.length === 0) {
      throw new ResourceServerInputError(
        `Line ${index + 1}: give the scope, a space, then what a user is asked to allow.`
      );
    }
    if (scope.length > SCOPE_MAX_LENGTH) {
      throw new ResourceServerInputError(
        `Line ${index + 1}: a scope is at most ${SCOPE_MAX_LENGTH} characters.`
      );
    }
    if (text.length > SCOPE_TEXT_MAX_LENGTH) {
      throw new ResourceServerInputError(
        `Line ${index + 1}: what a user is asked is at most ${SCOPE_TEXT_MAX_LENGTH} characters.`
      );
    }
    return { scope, text: { en: text } };
  });
}

/**
 * The register form's input as the developer API takes it.
 *
 * @throws ResourceServerInputError for a field the form refuses
 */
export function resourceServerInputOf(
  data: unknown
): CreateResourceServerInput {
  if (typeof data !== 'object' || data === null) {
    throw new ResourceServerInputError('Fill in the form.');
  }
  const fields = data as Record<string, unknown>;
  const resource =
    typeof fields['resource'] === 'string' ? fields['resource'].trim() : '';
  const name = typeof fields['name'] === 'string' ? fields['name'].trim() : '';
  if (resource.length === 0)
    throw new ResourceServerInputError('Give the server’s URL.');
  if (resource.length > RESOURCE_MAX_LENGTH) {
    throw new ResourceServerInputError(
      `The server’s URL is at most ${RESOURCE_MAX_LENGTH} characters.`
    );
  }
  if (name.length === 0)
    throw new ResourceServerInputError('Give the server a name.');
  if (name.length > RESOURCE_SERVER_NAME_MAX_LENGTH) {
    throw new ResourceServerInputError(
      `A name is at most ${RESOURCE_SERVER_NAME_MAX_LENGTH} characters.`
    );
  }
  const scopes = Array.isArray(fields['scopes'])
    ? fields['scopes']
    : scopesOfLines(
        typeof fields['scopeLines'] === 'string' ? fields['scopeLines'] : ''
      );
  return { resource, name, scopes: scopes.map(scopeOf) };
}

/** One scope of already-split input, checked as {@link scopesOfLines} checks a line. */
function scopeOf(value: unknown): CreateResourceServerInput['scopes'][number] {
  const entry = (
    typeof value === 'object' && value !== null ? value : {}
  ) as Record<string, unknown>;
  const text = entry['text'];
  const english =
    typeof text === 'object' && text !== null
      ? (text as Record<string, unknown>)['en']
      : undefined;
  if (typeof entry['scope'] !== 'string' || typeof english !== 'string') {
    throw new ResourceServerInputError(
      'Each scope needs a value and what a user is asked.'
    );
  }
  const [checked] = scopesOfLines(`${entry['scope']} ${english}`);
  if (checked === undefined) {
    throw new ResourceServerInputError(
      'Each scope needs a value and what a user is asked.'
    );
  }
  return entry['sensitive'] === true
    ? { ...checked, sensitive: true }
    : checked;
}
