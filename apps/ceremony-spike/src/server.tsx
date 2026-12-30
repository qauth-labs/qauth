/**
 * The spike's Start server entry: Start's own, with one render handler more.
 *
 * With hydration on it is Start's default, `defaultStreamHandler`. With it off
 * the page is rendered to a string and sent as it is. Start's handlers pass
 * the HTML through `transformHtmlStringWithRouter` or its stream twin, which
 * writes the router's dehydrated state as an inline `<script>` (`$_TSR`) even
 * when the document renders no `<Scripts />`: the proxy's policy refuses that
 * script. Skipping the transform leaves a page with no framework script at
 * all (the `transform` set-up shows the script written without `<Scripts />`).
 * Start 1.169 has no option for it; router-core 1.171 carries a
 * `disableHydration()` that Start's handler does not call yet.
 */
import { getSsrStatus } from '@tanstack/react-router/ssr/server';
import {
  createServerEntry,
  createStartHandler,
  defaultStreamHandler,
  defineHandlerCallback,
  StartServer,
} from '@tanstack/react-start/server';
import { renderToString } from 'react-dom/server';

import { hydrates } from './hydration';

const serverOnlyRender = defineHandlerCallback(
  ({ router, responseHeaders }) => {
    try {
      const html = renderToString(<StartServer router={router} />);
      responseHeaders.set('content-type', 'text/html; charset=utf-8');
      return new Response(
        html.startsWith('<!DOCTYPE') ? html : `<!DOCTYPE html>${html}`,
        {
          status: getSsrStatus(router),
          headers: responseHeaders,
        }
      );
    } finally {
      router.serverSsr?.cleanup();
    }
  }
);

/** Start's own handler: when the page hydrates, and in the `transform` set-up. */
const startHandles = () =>
  hydrates() || process.env['SPIKE_HYDRATION'] === 'transform';

const fetch = createStartHandler((context) =>
  startHandles() ? defaultStreamHandler(context) : serverOnlyRender(context)
);

export default createServerEntry({ fetch });
