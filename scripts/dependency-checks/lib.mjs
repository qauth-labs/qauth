/**
 * Declared dependencies (#370, #1560): every package a project's shipped source
 * imports is in a production section of its package.json, and nothing there is
 * unused. `check.mjs` is the CLI that finds the imports and reports; this
 * module holds the rule and its exceptions, so the tests drive it on plain
 * objects.
 *
 * Why it matters: every bundle an image ships is made of what those imports
 * resolve to, so the manifest must say what reaches production, and an SDK's
 * manifest is what its users install. In the dev workspace the root hoists
 * some packages and an undeclared import resolves anyway, to whatever version
 * is there; that is how a container once crash-looped on boot.
 *
 * A production range is `catalog:` or `workspace:`, so it always names the
 * version the workspace installs and tests, and `pnpm install
 * --frozen-lockfile` refuses a catalog entry that does not exist. A range
 * written out would be checked by nothing in `peerDependencies`: the install
 * passes while devDependencies brings another version, and a published SDK
 * could then ask for a release it was never tested with.
 *
 * Zero runtime dependencies — no imports at all.
 */

/**
 * Files inside a project that are NOT part of what it ships: build tooling and
 * test code. A package imported only from these belongs in devDependencies, so
 * their imports do not count.
 */
export const NON_SHIPPED_FILES = [
  '{projectRoot}/vite.config.ts',
  '{projectRoot}/vite.config.mts',
  '{projectRoot}/vitest.config.mts',
  // Tooling beside src/ that the typecheck target reads too: wire-suite's
  // runner config, infra-db's drizzle-kit config, crypto-native's packaging
  // script and resource-guard's runnable example. None of them ships with the
  // package.
  '{projectRoot}/vitest.*.config.ts',
  '{projectRoot}/drizzle.config.ts',
  '{projectRoot}/scripts/**',
  '{projectRoot}/examples/**',
  // An SDK's shared test vector adapter and claims (#597): run by the vector
  // runner in libs/shared/test-vectors, never shipped (the npm build compiles
  // src/ alone), so its imports (vitest) are test-scope.
  '{projectRoot}/vectors/**',
  // libs/ui's component gallery (#556): a Vite dev page beside src/, run by
  // `nx run ui:gallery` and never built or shipped, so its imports (vite and
  // its plugins) are dev-scope.
  '{projectRoot}/gallery/**',
  '{projectRoot}/**/*.test.ts',
  '{projectRoot}/**/*.test.tsx',
  '{projectRoot}/**/*.spec.ts',
  '{projectRoot}/**/*.spec.tsx',
  // Vitest harness for infra-db's `*.integration.test.ts` suites. It sits under
  // src/ (so the typecheck target reads it) but is deliberately not re-exported
  // from the library's entry point, so its imports are test-scope.
  '{projectRoot}/**/integration-setup.ts',
  // #240's E2E harness and reference mock wallet. Same shape as
  // integration-setup.ts above: under src/, but imported only by
  // `*.integration.test.ts` and never reachable from main.ts, so its imports
  // (jose) are test-scope.
  '{projectRoot}/src/testing/**',
  // docs-site's drift guards. Same shape as src/testing/** above: under src/
  // but imported only from the sibling `*.test.ts` files — astro.config.mjs,
  // content.config.ts and the .astro pages reach src/lib/ and src/plugins/
  // only, never src/invariants/. Its imports (github-slugger) are test-scope.
  '{projectRoot}/src/invariants/**',
];

/**
 * Packages a project uses through a channel the import scan cannot see, by the
 * project's directory. Scoped to one project each rather than listed for the
 * whole workspace, so the check stays sharp everywhere else.
 *
 * @type {Readonly<Record<string, readonly string[]>>}
 */
export const EXEMPT = {
  // `react-dom` and `tailwindcss` are peerDependencies: requirements this
  // component library places on its host, not packages it imports. `react-dom`
  // renders the exported components (only the .test.tsx files import it
  // directly); `tailwindcss` is the styling contract behind every utility
  // class the components emit. Neither has an import site in shipped source,
  // by design. The three @fontsource packages are the design system's
  // self-hosted fonts: src/styles/fonts.css imports them, and the scan reads
  // only JS and TS imports, never CSS @import.
  'libs/ui': [
    'react-dom',
    'tailwindcss',
    '@fontsource-variable/dm-sans',
    '@fontsource-variable/jetbrains-mono',
    '@fontsource/instrument-serif',
  ],
  // Astro loads @astrojs/markdown-remark at config time, when
  // `markdown.remarkPlugins` is set: since 7.4 the unified Markdown pipeline is
  // an optional peer that astro resolves itself, so nothing in the site imports
  // it. @qauth-labs/ui is the design system: astro.config.mjs names its
  // stylesheets in Starlight's `customCss`, as strings the scan does not read
  // as imports.
  'apps/docs-site': ['@astrojs/markdown-remark', '@qauth-labs/ui'],
  // The stack spike's browser checks (#471): its Playwright config and e2e/
  // suite import @playwright/test, and harness/ (the stub servers and proxy
  // they start) imports parse5. Neither is part of the app's build; both are
  // devDependencies.
  'apps/ceremony-spike': ['@playwright/test', 'parse5'],
  // The reference ceremony app (#571) writes React only as JSX, which compiles
  // to imports of `react/jsx-runtime` that the scan does not read; its server
  // renders with react-dom, which needs react.
  'apps/ceremony-app': ['react'],
  // The browser checks of #557: a test harness that is never built, published
  // or deployed, so its src/ and e2e/ are test code whose imports (Playwright,
  // axe, the registry's zod schemas and the delurio its replay reads the graphs
  // with, #566) are devDependencies, like ceremony-spike's above.
  'apps/ui-checks': [
    '@playwright/test',
    '@axe-core/playwright',
    '@delurio/cli',
    'axe-core',
    'zod',
  ],
  // @qauth-labs/ui is the design system: helpers/ui-assets.ts reads its
  // stylesheets and fonts as files (require.resolve), which the scan does not
  // read as imports.
  'apps/auth-server': ['@qauth-labs/ui'],
};

const PRODUCTION_SECTIONS = [
  'dependencies',
  'peerDependencies',
  'optionalDependencies',
];

/** A range pnpm takes from the workspace. */
const WORKSPACE_RANGE = /^(?:catalog|workspace):/;

/**
 * What is wrong with one package.json, worded to stand alone.
 *
 * @param {object} manifest the parsed package.json
 * @param {Iterable<string>} imported the packages the project's shipped source imports
 * @param {readonly string[]} [exempt] packages not to report as missing or unused
 * @returns {string[]} one line per problem; empty when it is right
 */
export function manifestProblems(manifest, imported, exempt = []) {
  const skipped = new Set(exempt);
  const used = new Set(imported);
  const sections = PRODUCTION_SECTIONS.map((section) => [
    section,
    manifest[section] ?? {},
  ]);
  const declared = new Set(
    sections.flatMap(([, entries]) => Object.keys(entries))
  );

  const missing = [...used]
    .filter((name) => !declared.has(name) && !skipped.has(name))
    .sort()
    .map((name) =>
      Object.hasOwn(manifest.devDependencies ?? {}, name)
        ? `"${name}" is imported by shipped source but is only in devDependencies, which do not say what ships; move it to dependencies`
        : `"${name}" is imported by shipped source but not declared; add it to dependencies`
    );
  const unused = sections.flatMap(([section, entries]) =>
    Object.keys(entries)
      .filter((name) => !used.has(name) && !skipped.has(name))
      .sort()
      .map(
        (name) =>
          `"${name}" is in ${section} but no shipped source imports it; remove it, or move it to devDependencies`
      )
  );
  const ranges = sections.flatMap(([section, entries]) =>
    Object.entries(entries)
      .filter(([, range]) => !WORKSPACE_RANGE.test(range))
      .map(
        ([name, range]) =>
          `"${name}" in ${section} has the range "${range}"; use "catalog:" or "workspace:", the version the workspace installs`
      )
  );
  return [...missing, ...unused, ...ranges];
}
