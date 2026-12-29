/**
 * The account console's Start server entry: Start's own handler and its
 * streaming renderer. The router puts the answer's nonce on each inline script
 * the renderer writes (`router.tsx`), and the request handler sends the
 * policy that allows it (`server/handler.ts`).
 */
import {
  createServerEntry,
  createStartHandler,
  defaultStreamHandler,
} from '@tanstack/react-start/server';

export default createServerEntry({
  fetch: createStartHandler(defaultStreamHandler),
});
