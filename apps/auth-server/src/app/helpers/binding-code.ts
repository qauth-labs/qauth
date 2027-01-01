import { isAgentType } from '@qauth-labs/shared-validation';

import { env } from '../../config/env';
import { type AuthorizeQuery, bindingCodeSchema } from '../schemas/oauth';

/**
 * THE CODE A PERSON COMPARES WITH THEIR AGENT'S SESSION (`qauth_binding_code`,
 * ADR-014 §1, #1714). The program that opens the browser shows a short code in
 * the agent's session and sends the same one here, and the consent step shows
 * it, so that the person can tell which session asks. It proves nothing, and
 * nothing but the consent step reads it.
 */

/** What {@link readBindingCode} found: the code, or why the request is refused. */
export type BindingCodeReading =
  | { readonly code: string | null }
  | {
      readonly refused: {
        readonly reason: string;
        /** For the client's developer. It repeats nothing the client sent. */
        readonly problem: string;
      };
    };

/**
 * The binding code of an authorization request, as the endpoint got it or as an
 * interaction holds it. Only an agent type may send one. While
 * `AUTHORITY_TREE_ENABLED` is off it is ignored, whoever sends it.
 */
export function readBindingCode(
  { qauth_binding_code: sent }: Pick<AuthorizeQuery, 'qauth_binding_code'>,
  client: Parameters<typeof isAgentType>[0]
): BindingCodeReading {
  // rfc6749@rfc6749 §3.1: a parameter sent without a value was not sent.
  if (!env.AUTHORITY_TREE_ENABLED || sent === undefined || sent === '')
    return { code: null };
  if (!isAgentType(client))
    return {
      refused: {
        reason: 'binding_code_not_agent_type',
        problem:
          'qauth_binding_code is taken only from an agent type of this server',
      },
    };
  const code = bindingCodeSchema.safeParse(sent);
  return code.success
    ? { code: code.data }
    : {
        refused: {
          reason: 'binding_code_malformed',
          problem:
            'qauth_binding_code must be given once, as 1 to 8 characters of A-Z and 0-9',
        },
      };
}
