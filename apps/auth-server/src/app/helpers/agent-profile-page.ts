import type { FastifyReply } from 'fastify';

import type { AgentProfile } from './agent-profile';
import { html, render, type SafeHtml } from './html';
import { uiStylesheetLink } from './ui-assets';

/**
 * The pages of an agent's public profile (#1666): the profile, and the one
 * answer for a handle with no public agent. Server-rendered, with the pages'
 * shared stylesheet, and no script or style of their own.
 *
 * What a person or a platform named is shown as text in a `<bdi>`, so that a name
 * in one writing direction does not reorder what QAuth says beside it.
 */

/** The owner of an agent whose account has no name in its profile. */
const UNNAMED_OWNER = 'a verified account of this issuer';

function page(title: string, body: SafeHtml): string {
  return render(
    html`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <meta name="robots" content="noindex" />
          <title>${title} — QAuth</title>
          ${uiStylesheetLink()}
        </head>
        <body>
          <main class="card">${body}</main>
        </body>
      </html>`
  );
}

/** One platform identity: the platform, and what that calls it when it does. */
function bindingItem({
  platform,
  externalLogin,
}: AgentProfile['bindings'][number]): SafeHtml {
  return externalLogin === null
    ? html`<li>${platform}</li>`
    : html`<li>${platform}: <bdi>${externalLogin}</bdi></li>`;
}

/**
 * The page of a profile.
 *
 * @param avatarPath - the path of the picture, on the origin that serves the page
 */
export function agentProfilePage(
  profile: AgentProfile,
  avatarPath: string
): string {
  const { name, displayName, description, active, owner, bindings } = profile;
  return page(
    `${displayName} (${name})`,
    html`${
        profile.avatar === null
          ? ''
          : html`<img class="avatar" src="${avatarPath}" alt="" />`
      }
      <h1><bdi>${displayName}</bdi></h1>
      <p><code>${name}</code></p>
      ${description === null ? '' : html`<p><bdi>${description}</bdi></p>`}
      <p>
        Owner:
        ${
          owner.displayName === null
            ? UNNAMED_OWNER
            : html`<bdi>${owner.displayName}</bdi>`
        }
      </p>
      <p>${active ? 'Active' : 'Deactivated'}</p>
      ${
        bindings.length === 0
          ? html`<p>It has no identity on another platform.</p>`
          : html`<p>Its identities on other platforms:</p>
              <ul>
                ${bindings.map(bindingItem)}
              </ul>`
      }
      <p class="status">${profile.statement}</p>`
  );
}

/**
 * Answer a handle with no public agent: `404`, which no cache keeps. The page
 * names nothing that was asked for, so it is the same for a private agent and for
 * a handle nobody has.
 */
export function sendNoAgentPage(reply: FastifyReply): FastifyReply {
  const title = 'There is no public agent here';
  return reply
    .code(404)
    .header('Cache-Control', 'no-store')
    .type('text/html; charset=utf-8')
    .send(
      page(
        title,
        html`<h1>${title}</h1>
          <p>
            No agent has this name, or its owner keeps its profile private.
            Check the address you opened.
          </p>`
      )
    );
}
