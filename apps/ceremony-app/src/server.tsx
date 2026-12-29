/**
 * The ceremony app's Start server entry: Start's own handler with the render
 * callback of `server/render.tsx`, which renders each page to a string and
 * sends it as it is. Start's default handlers pass the HTML through its
 * transform, which writes the router's state as an inline `<script>` even
 * when the document renders no `<Scripts />`; the proxy's policy refuses it
 * (ADR-020 §6, "Spike result").
 *
 * The built server (`node-entry.ts`) runs this handler inside the request
 * handler of `server/handler.ts`, which refuses a QAuth cookie, opens each
 * request's context and serves the hashed assets. The Vite dev server
 * (`nx dev ceremony-app`, the dev Compose service) calls this entry itself,
 * so in dev it wraps the same request handler around it. Vite answers its
 * own files (`/ui/@vite/`, `/ui/@fs/`, the sources) before this entry, so
 * they meet none of the handler's rules, and the browser's address is not
 * known there: in dev every browser shares one step-read limit.
 */
import {
  createServerEntry,
  createStartHandler,
} from '@tanstack/react-start/server';

import { CHALLENGE_FRAME_SCRIPT_URL } from './enhance/scripts';
import { DEV_SERVER } from './server/config';
import { createCeremonyHandler } from './server/handler';
import { renderServerOnly } from './server/render';

const startHandler = createStartHandler(renderServerOnly);

export default createServerEntry({
  fetch: DEV_SERVER
    ? createCeremonyHandler({
        render: startHandler,
        assets: (_request, next) => next(),
        challengeFrameScript: CHALLENGE_FRAME_SCRIPT_URL,
      })
    : startHandler,
});
