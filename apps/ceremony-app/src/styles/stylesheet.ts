import appCss from './app.css?url';

/**
 * The URL of the app's one stylesheet, under `/ui/assets/` with a hash of its
 * content in its name: the root route links it, and so does the document of
 * the error pages the request handler answers before the router.
 */
export const STYLESHEET_URL: string = appCss;
