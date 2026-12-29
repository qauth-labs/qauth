import { playwright } from '@vitest/browser-playwright';
import type {
  TestProjectInlineConfiguration,
  UserWorkspaceConfig,
} from 'vitest/config';

/** The name every browser test ends in; every other `*.test.*` file runs in Node. */
export const BROWSER_TESTS = '**/*.browser.test.{ts,tsx}';

interface BrowserProjectOptions {
  /** The project's folder: its tests are found under it. */
  readonly root: string;
  /** The Vite plugins the app builds its stylesheet with (Tailwind's). */
  readonly plugins?: UserWorkspaceConfig['plugins'];
  /** The app's stylesheet, from `root`: the tests' page loads it, as the app's pages do. */
  readonly stylesheet?: string;
  /**
   * What Vite bundles for the page before the run, beyond the packages its scan of the test files
   * finds, and what it must leave alone. A package found only in the middle of the run would reload
   * the page under a test.
   */
  readonly optimizeDeps?: {
    readonly include?: string[];
    readonly exclude?: string[];
  };
}

/**
 * The browser tests of a UI project (#1556): its `*.browser.test.*` files, in Vitest Browser Mode
 * on the headless Chromium of the pinned Playwright. A component is laid out, focused and clicked
 * by a real engine, so a test sees what a person's browser does and no DOM is patched to make it
 * run.
 *
 * A Vitest config names it in `test.projects` beside its Node project. It stands alone
 * (`extends: false`): the root config's settings are for tests in Node, and it leaves
 * these files out.
 */
export function browserProject({
  root,
  plugins = [],
  stylesheet,
  optimizeDeps = {},
}: BrowserProjectOptions): TestProjectInlineConfiguration {
  return {
    extends: false,
    root,
    plugins,
    // Vite would transform, ahead of the page, what a mocked module imports: a server module that
    // resolves only in the app's own build. The page never asks for it.
    server: { preTransformRequests: false },
    // The JSX transform adds this import after the scan has read the files.
    optimizeDeps: {
      ...optimizeDeps,
      include: ['react/jsx-dev-runtime', ...(optimizeDeps.include ?? [])],
    },
    test: {
      name: 'browser',
      include: [`src/${BROWSER_TESTS}`, `gallery/src/${BROWSER_TESTS}`],
      setupFiles: stylesheet === undefined ? [] : [stylesheet],
      css: true,
      // As long as `expect.element` may wait: Vitest's 1 s is short for a CI runner that runs the
      // whole suite beside the browser.
      expect: { poll: { timeout: 10_000 } },
      restoreMocks: true,
      unstubGlobals: true,
      browser: {
        enabled: true,
        headless: true,
        // No Vitest UI and no picture of a failure: the locator's error prints the page.
        ui: false,
        screenshotFailures: false,
        viewport: { width: 1280, height: 800 },
        provider: playwright({
          // The page reaches this machine alone: anything else goes to a proxy that is not there,
          // so a test that forgets a stub fails instead of calling a live host.
          launchOptions: {
            proxy: {
              server: 'http://127.0.0.1:1',
              bypass: 'localhost,127.0.0.1',
            },
          },
          // Fixed, as in apps/ui-checks: a date or a number reads the same on every machine.
          contextOptions: { locale: 'en-US', timezoneId: 'UTC' },
        }),
        instances: [{ browser: 'chromium' }],
      },
    },
  };
}
