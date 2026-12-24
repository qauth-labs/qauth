# The sample realm

The realm `acme`, exported by a real Keycloak 26.8.4 with `kc.sh export`. The
end-to-end migration test
(`apps/auth-server/src/app/keycloak-migration.integration.test.ts`) converts it,
imports it and signs its people in. CI reads the files here and never runs
Keycloak.

| File          | What it is                                                              |
| ------------- | ----------------------------------------------------------------------- |
| `export.json` | The export, made by the script below. Do not edit it by hand.           |
| `report.json` | The report `qauth migrate keycloak` must write for it: the golden file. |

What the realm holds, and why, is in
`apps/cli/src/scripts/keycloak-sample/realm.ts`. Every secret in it is made up
and starts with `fixture-only-`; a person's password is
`fixture-only-password-<name>`, and the export holds the hash Keycloak made of
it. The realm's own keys are replaced in the export with such a placeholder.

## Make the export again

Do it when `realm.ts` changes, or to move to another Keycloak: set `VERSION` and
`IMAGE`, the tag with its digest, in
`apps/cli/src/scripts/keycloak-sample/keycloak.ts`.

```bash
pnpm exec nx run cli:keycloak-sample
pnpm exec nx test cli -- -u
```

The first command needs Docker. It starts an empty Keycloak from the pinned
image, builds the realm through the admin API, exports it, writes `export.json`
and removes the container. The second writes `report.json` again: read its diff
before you commit both.

Without Docker, unpack the same version's release and run it with the Java it
needs:

```bash
pnpm exec nx run cli:keycloak-sample --keycloak-home=<directory of the release>
```

Keycloak makes some ids and every salt, hash and time anew in each realm, so two
exports are never the same bytes. The script compares the rest and prints where
the new export is not the committed one. To compare alone, and write nothing:

```bash
pnpm exec nx run cli:keycloak-sample --check
```

It exits 1 when there is a difference.
