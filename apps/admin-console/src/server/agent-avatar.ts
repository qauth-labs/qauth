import { requireSignedIn } from './console-data';
import { answerLogoImage } from './logo-store';
import { currentRequest } from './request-context';

/**
 * AN AGENT'S PICTURE (#1730, ADR-014 §13), on the server only: `GET /agents/<id>/avatar` answers its
 * PNG from the console's own origin, which the page's policy asks for. The agent's public address of
 * it is no use here: a private agent has none.
 */

/** A UUID, as the admin API names a realm. */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * How long a browser keeps an agent's picture: a list shows many, and its address holds the
 * picture's SHA-256. Short, as a picture the owner took away should be gone soon.
 */
const AVATAR_CACHE_CONTROL = 'private, max-age=300';

/**
 * Answer `GET /agents/<id>/avatar`: the stored PNG of the agent of the realm `?realm=` names, or of
 * the console's own, as `agents.avatar.get` gives it, decoded. It asks the admin API that one thing:
 * it decides what the admin may read, and a list of agents asks for many pictures.
 */
export async function answerAgentAvatar(
  request: Request,
  agentId: string,
  traceId: string,
  locale: string
): Promise<Response> {
  return answerLogoImage(
    request,
    async () => {
      const { admin } = await requireSignedIn();
      const { settings } = currentRequest();
      const asked = new URL(request.url).searchParams.get('realm');
      const realmId =
        asked !== null && UUID_PATTERN.test(asked)
          ? asked.toLowerCase()
          : settings?.realmId;
      if (realmId === undefined)
        throw new Error('a signed-in console has its realm');
      return (await admin.agents.avatar.get({ path: { realmId, agentId } }))
        .data.image;
    },
    traceId,
    locale,
    AVATAR_CACHE_CONTROL
  );
}
