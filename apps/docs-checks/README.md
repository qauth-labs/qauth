# docs-checks

The checks that compare the docs with the code of the libraries (#1044):

- `reference/realm-policies.md`, `reference/experimental-features.md` and
  `operate/configuration.md` are generated from the registries of `server-realm-policy`,
  `shared-stability` and `server-config`, and must match what they render, formatted with Oxfmt;
- every realm policy field's docs link names a page of the docs site and a heading on it;
- the docs pages flagged `experimental: true` and the experimental-feature registry match one to
  one (#477), and the decision records and evidence paths the registry names exist (#476);
- the example of `reference/realm-file.md` is a valid realm file for the parser and the published
  JSON Schema of `realm-file`, the page describes every section with its natural key, and every
  seed manifest example of the docs is a valid realm file (#515);
- the PQC operator runbook, `operate/pqc-runbook.md`, names only settings of the configuration
  registry and event types of the event registry, every identifier in its inline code and every
  guard mode it names is defined in the file `pqc-runbook-page.test.ts` lists for it, and the log
  lines that test lists are quoted as the code writes them (#1202);
- the tokens of delurio's kit for `libs/ui` (`graphs/kits/libs-ui`) are those of `libs/ui`, every
  UI graph names that kit, the pinned delurio rejects each copy of the replay's fixture graph
  (`apps/ui-checks/fixtures/replay/graphs`) that breaks one UI rule, and every action a graph draws as dangerous carries the intent that holds
  it to a confirmation (#561);
- the graph guide, `graphs/README.md`, does what it says: its example passes the graph checks and
  fails as shown once its field is added, every command it names is a target, and the delurio it names
  and links to is the pinned one (#570);
- each threat of ADR-014 and each decision of ADR-015 and ADR-016 has a section in
  `docs/security/authority-tree-tests.md`, whose lines each name a test that exists and is not switched
  off, an issue or the residual risk; `docs/security/threat-model.md` names every setting of the Authority
  Tree and every route that only a switch turns on, by comparing the two committed API documents; and the
  export of the maximal one turns on every switch of the tree (#1738);
- `CONTRIBUTING.md` and the pull request template have the same definition-of-done line for a flow or
  a screen (#569, #570);
- no project but the docs site and this one names a docs file in its Nx inputs, beyond the eight
  pages a project generates or checks itself, which `docs-inputs.test.ts` lists with the reason
  for each.

```bash
pnpm nx test docs-checks        # run the checks
pnpm nx test docs-checks -- -u  # regenerate the pages after a registry change, the kit's tokens after a token
```

## Why a project of its own

These checks used to be the libraries' own tests, with the docs among their inputs. Under the
whole-project selection Nx 24's migration had kept (`affected.legacy`), a docs edit touched those
libraries and marked every project depending on them affected, the auth server and its integration
suite among them. Here the checks read the docs from a project nothing may depend on, which a
module-boundary constraint in `.oxlintrc.json` enforces, and the libraries' test inputs are their
own files. `nx affected` now selects tasks by their inputs, so a docs edit reruns these checks and
nothing else.

The libraries' own tests still check what each registry renders; this project checks the committed
files. CI runs these tests in the `coverage` job's repository-wide Vitest run, like every other unit
test, or in the `docs-checks` job when a pull request changes prose alone.
