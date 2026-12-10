/**
 * The ceremony app's Start server entry: Start's own handler with the render
 * callback of `server/render.tsx`, which renders each page to a string and
 * sends it as it is. Start's default handlers pass the HTML through its
 * transform, which writes the router's state as an inline `<script>` even
 * when the document renders no `<Scripts />`; the proxy's policy refuses it
 * (ADR-020 §6, "Spike result").
 */
import { createServerEntry, createStartHandler } from '@tanstack/react-start/server';

import { renderServerOnly } from './server/render';

export default createServerEntry({ fetch: createStartHandler(renderServerOnly) });
