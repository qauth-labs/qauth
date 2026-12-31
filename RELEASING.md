# Releasing QAuth

Releases are a maintainer's job. CI builds, checks and stages everything; a
maintainer pushes the tag and approves what CI staged.

**One tag releases everything at QAuth's version.** A tag `vX.Y.Z` (a release)
or `vX.Y.Z-rc.N` (a release candidate) starts two workflows:

| Workflow             | What it releases at that version                                                                                                                          | Environment |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------- |
| `release-images.yml` | The images `auth-server`, `migration-runner`, `ceremony-app`, `account-console`, `admin-console` and `developer-portal`, signed                           | `release`   |
| `release-npm.yml`    | Every SDK package in `libs/sdk/`, for example `@qauth-labs/resource-guard`, and the `qauth` command, one file attached to the release with its provenance | `npm`       |

The same tag also runs `crypto-native.yml`, which builds the native ML-DSA
binding on its own and attests it. It waits for no approval, and no other
workflow waits for it.

There are no per-package versions or tags. QAuth's version lives in its tags
and in the `## [X.Y.Z]` sections of `CHANGELOG.md`; every `package.json` in the
repository stays at `0.0.0`, and the npm workflow writes the tag's version into
each SDK package just before it packs it, and into the `qauth` command before it
builds it. So the tag is the only place a
version is decided, and the SDK release notes are QAuth's CHANGELOG section.

Both workflows live in the repository's workflows directory. Neither publishes
with a stored token: images are pushed with the run's own token and signed
through its OIDC identity, npm accepts the packages through trusted publishing, and the
`qauth` command's provenance is signed through the run's OIDC identity too.

**A job that signs builds nothing.** A job with the run's OIDC identity
(`id-token: write`) could sign anything in QAuth's name. So it checks out no
code, runs no build and installs only the tools it signs with: it takes what
another job built, by its digest. These are `sign` in `release-images.yml`,
`cli-attest` in `release-npm.yml` and `attest` in `crypto-native.yml`. The one
exception is `publish` in `release-npm.yml`, which installs the exact npm version
that stages the packages. The unit test in `scripts/release-signing` holds
every job of the three workflows to this, a new one too.

The `qauth` command is a file on the release, not an npm package. It is one
bundled program that Node runs alone, so a package would add only a second name
to protect and another trusted publisher to keep.

## The version rule

- Images, SDK packages and the `qauth` command carry the same version: the
  tag's.
- A release `vX.Y.Z` tags the images `X.Y.Z` and `X.Y`, and puts the packages
  on npm's `latest` dist-tag.
- A release candidate `vX.Y.Z-rc.N` tags the images `X.Y.Z-rc.N` only, and puts
  the packages on `next`.
- There is no `latest` image tag before 1.0, and the npm workflow refuses a
  `1.x` version until the stability review of ADR-018 §5 has happened.
- Nothing before 1.0 is covered by the stability promise: a minor `0.Y` may
  break, and the CHANGELOG says how.

## One-time setup

1. **Environments.** In the repository settings (Settings → Environments):
   - `release`: add yourself as required reviewer, and limit deployment
     branches and tags to the tag pattern `v*`.
   - `npm`: the same, yourself as required reviewer and tags `v*`.
   - `image-scan`: no reviewer, and deployment limited to the branch `main` and
     the tag pattern `v*`. It holds the one stored token of a release (step 5).
     Set the limit before you store the token: a run that names an environment
     which does not exist creates it with no limit at all.
2. **Images.** After the first release of an image, open its package in the
   organization's packages, set its visibility to public, and link it to this
   repository if it is not linked already: a new organization package starts
   private, and until then nobody else can pull it. `qauth/auth-server` and
   `qauth/migration-runner` are set up. The first tag that publishes
   `qauth/ceremony-app`, `qauth/account-console`, `qauth/admin-console` and
   `qauth/developer-portal`, a release candidate included, needs it for each of
   them.
3. **npm, per SDK package.** npm sets up a trusted publisher in the package's
   own settings page, so the package has to exist first.
   1. A placeholder `0.0.0`, published once by hand with 2FA and deprecated.
      `@qauth-labs/resource-guard@0.0.0` is already published and deprecated;
      `@qauth-labs/plugin-sdk`, `@qauth-labs/node` and `@qauth-labs/admin` each
      need a placeholder and a trusted publisher before the first tag that
      releases them. For a
      later SDK, from an empty directory:
      ```sh
      pkg='@qauth-labs/new-sdk'   # the new SDK's package name
      npm init --scope=@qauth-labs -y
      npm pkg set "name=$pkg" version=0.0.0 \
        description='Placeholder; see https://github.com/qauth-labs/qauth'
      echo "# $pkg" > README.md
      npm publish --access public
      npm deprecate "$pkg@0.0.0" 'Placeholder; install a real version.'
      ```
   2. In the package's settings on npmjs.com, add a trusted publisher with
      exactly these values:

      | Field                | Value                               |
      | -------------------- | ----------------------------------- |
      | Organization or user | `qauth-labs`                        |
      | Repository           | `qauth`                             |
      | Workflow filename    | `release-npm.yml`                   |
      | Environment name     | `npm`                               |
      | Allowed actions      | stage publishing only (the default) |

      The fields are case-sensitive, and npm checks them only at publish time.

   3. Push the first release tag **within 2 days**: npm lets a new
      trusted-publisher configuration expire if its first publish does not come
      in that time. If it expires, delete it and add it again.
4. **The site.** qauth.dev reads the status feed of the latest published
   release. Create a build hook for the site in its host's settings and store
   its URL as the Actions secret `SITE_BUILD_HOOK` of this repository. Without
   it, `site-rebuild` fails on each published release and the site keeps
   showing the previous one. The site also has to serve the feed it was built
   from at `https://qauth.dev/qauth-status.json`: `site-rebuild` reads there
   which release the site shows, and fails while it cannot.
5. **The image scan.** It is off until the repository variable
   `IMAGE_SCAN_ENABLED` is `true`. Until then a release skips its `scan` job and
   sets its tags without a scan, and the weekly and the manual run of
   `image-scan` do nothing. In ENOCSI:
   - a project `qauth` with one repository per image, named as the image is:
     `auth-server`, `migration-runner`, `ceremony-app`, `account-console`,
     `admin-console` and `developer-portal`. A new image needs its repository,
     with the policy below, before the first tag that publishes it.
   - a policy for all of them that blocks on a critical finding with a fixed version.
     It alone decides what stops a release; nothing in this repository checks
     it. A finding that no version fixes should not block, since nobody can act
     on it here.
   - an API token, stored as the secret `ENOCSI_CUSTOM_TOKEN` of the
     `image-scan` environment, not of the repository. Create the environment
     with its limit first (step 1).

   Then switch it on: in the repository settings (Settings → Secrets and
   variables → Actions → Variables), set `IMAGE_SCAN_ENABLED` to `true`. From
   then on a release sets no image tag unless the scan passes. Change the
   variable only while no release is unfinished: a run that skipped the scan
   before the change sets no tag when its failed jobs are run again.

   Say in the CHANGELOG and on the docs page `operate/images`, which until then
   says that no release is scanned, that releases are scanned now. Prove, before
   the next tag, that the scan stops a release:
   1. The images of 0.3.1 have a critical finding with a fix. On your own
      machine, have the analyzer scan `auth-server:0.3.1` once under the name of
      each repository above: the name alone selects the policy. Every scan has
      to exit 1. If one passes, the policy is not in force for that repository,
      or ENOCSI does not know the finding.
   2. ENOCSI gives its verdict by the repository's name, not by the scan. In a
      repository made for this test and under the same policy, have the analyzer
      scan an image that passes and right after it `auth-server:0.3.1`. The
      second has to exit 1. If it exits 0, ENOCSI answered with the first
      verdict, and a release could pass the same way.
   3. Start `image-scan` by hand on `main`. It scans the images of the latest
      release, whichever that is by then. Each has to end in a verdict, `Pass`
      or `Block`: that proves the token, the environment and the names.

6. **Release tags.** Two tag rules in the repository settings (Settings → Rules →
   Rulesets), both active for the tag pattern `v*`:
   - `Release tags: only admins create`: "Restrict creations", with the
     repository's administrators alone on the bypass list. Nobody else can
     create a release tag, so nobody else can start a release.
   - `Release tags: never moved or deleted`: "Restrict updates" and "Restrict
     deletions", with nobody on the bypass list. No release tag moves, an
     administrator's included, so a tag names the same commit for good.

   These two are the gate. The workflows' own check of the commit (Release,
   step 3) catches a mistake only, since the tagged commit could change it.

## Release

1. On a branch, move the `## [Unreleased]` notes in `CHANGELOG.md` under
   `## [X.Y.Z] - <date>` and merge it through a pull request. A release
   candidate has no section of its own: its notes are the `Unreleased` section
   at the tagged commit.

   A release ships the base images the Dockerfiles pin, so take the newest ones
   first: merge Dependabot's open image pull requests, then list the images
   whose tag has a newer digest, with Docker running:

   ```sh
   git grep -hoE '[a-z0-9./-]+:[A-Za-z0-9.-]+@sha256:[0-9a-f]{64}' | sort -u |
     while read -r image; do
       newest="$(docker buildx imagetools inspect "${image%@*}" --format '{{.Manifest.Digest}}')"
       [ "$newest" = "${image#*@}" ] || echo "$image is now $newest"
     done
   ```

   Dependabot waits 7 days before it proposes a digest. Move an older one that
   has no pull request by hand, and look at Dependabot's log for the reason.

   BuildKit, which builds the images, is named by one exact version, so that list
   never shows it. Look at its
   [releases](https://github.com/moby/buildkit/releases), and move the version
   and the digest by hand, in both places of `release-images.yml`.

2. List what is new for qauth.dev, on the commit you will tag:

   ```sh
   curl -fsSL --create-dirs -o tmp/latest.json \
     https://github.com/qauth-labs/qauth/releases/latest/download/qauth-status.json
   node scripts/site-status/export.mts X.Y.Z tmp/next.json
   node scripts/site-status/compare.mts tmp/latest.json tmp/next.json
   ```

   It names each feature that is new, gone or changed since the latest release.
   The site does not build while the feed holds a feature it has no text for, so
   give the site its text for each listed feature first, and tag only then. The
   run of `release-npm` puts the same list in its summary.

3. Tag the merge commit and push the tag:

   ```sh
   git tag -s vX.Y.Z <merge commit>
   git push origin vX.Y.Z
   ```

   Only an administrator of the repository can create the tag, and nobody can
   move or delete it afterwards (One-time setup, step 6). The commit has to be
   on `main`: the first job of each workflow refuses any other
   (`scripts/release-commit/on-main.sh`), before anything is built or staged. A
   refused tag stays, so release the right commit under the next version.

4. Two runs wait for you. Approve both environments:
   - `release-images`: the approval lets `publish` build each image and push it
     by digest. With no further approval, `sbom` writes the SBOM of each pushed
     digest, and `sign` signs the digest and attaches the provenance and the
     SBOM. The run summary lists the signed digests. Then the run verifies every
     digest with the commands of the
     [Published images](https://docs.qauth.dev/operate/images/) page, starts
     each browser app's image for two realm hosts, signs people in on the
     reference distributed deployment made of the published images alone, and,
     where the image scan is on (One-time setup, step 5), has ENOCSI scan every
     digest for known vulnerabilities. Only when all of that is green does it
     set the tags. If a job fails, use "Re-run failed jobs": a failed `sign`
     signs the same digest again and builds nothing, while running every job
     again builds other digests, and a version that is already tagged is
     refused. For a failed `scan` job, see
     [below](#when-the-image-scan-stops-a-release).
   - `release-npm`: every SDK is packed at `X.Y.Z`, checked, installed into an
     empty project, and staged on npm with provenance. The `qauth` command is
     built at `X.Y.Z`, run in a job with no checkout, and attested in another.
     The run then leaves a draft release holding the SDK tarballs, their `.sha256`
     checksums, `qauth.cjs` with its `qauth.cjs.sha256`,
     `release-notes-X.Y.Z.md`: the CHANGELOG section in full (for a release
     candidate, the `Unreleased` section), and `qauth-status.json`: every
     feature of `apps/docs-site/src/lib/status.ts` by its stable id, with its
     state and gating flag, which qauth.dev reads. The release body stays short, since
     the repository host refuses one over 125,000 characters: it names the
     version and the kind of release, links the section in `CHANGELOG.md` at
     the tag and the upgrade guide, and says how the packages are staged.
5. Once the `tag` job of `release-images` is green, approve each staged package
   on npmjs.com (the package's Staged Packages tab, or `npm stage approve <id>`
   with 2FA). Only now is it installable, and a published version cannot be
   taken back.
6. Verify, then publish the draft release:
   - the `tag` job of `release-images` is green, and each image can be pulled
     without signing in to the registry (the visibility of a new package,
     above);
   - each package from a clean directory:
     ```sh
     npm view @qauth-labs/resource-guard@X.Y.Z dist.attestations
     npm install @qauth-labs/resource-guard@X.Y.Z && npm audit signatures
     ```
   - the `qauth.cjs` of the draft, with the command of
     [Install it](https://docs.qauth.dev/operate/realm-file/#install-it).

   Publishing a release `X.Y.Z` (not a release candidate) starts
   `site-rebuild`, which asks qauth.dev to rebuild from that release's
   `qauth-status.json` and waits until the site shows the release. It is green
   only then. After 20 minutes it is red, and its error names the release the
   site still shows, or says that the site does not say which one it shows.
   Look at the site's latest build, add the text it misses, and run the job
   again: it asks for a new build and waits again.

7. After a release tag `vX.Y.Z` (not a release candidate), empty
   `stable-surface/approved-breaks.json` in a pull request. The release is now
   the stable-surface baseline, so every approval it shipped matches no break and
   fails the check on every pull request until it is removed. Release candidates
   are never the baseline, so their approvals stay until the release.

Every pull request runs the npm workflow as a dry run: it stamps the newest
version `CHANGELOG.md` names into each SDK, packs, checks and installs it,
builds and runs the `qauth` command, builds that version's release body, notes
file and status feed, lists what that feed changes for qauth.dev, and publishes
nothing.

## When the image scan stops a release

This applies once the image scan is on (One-time setup, step 5). The `scan` job
of `release-images` passes only when ENOCSI answers `Pass` for every image.
Otherwise no image of the release gets its tag. The job's log says which of
these two it was.

**ENOCSI blocked the image** (`Process blocked`). The finding, its package and
the version that fixes it are in ENOCSI, in the project `qauth`, under the
repository with the image's name.

- **It reaches QAuth:** fix it on `main` and release the next version. Running
  the release again does not help, since every image is built on the base image
  its Dockerfile pins. Where the fix goes depends on what brought the package:
  - the base image, and a newer `node:26-trixie-slim` (the auth server) or
    `gcr.io/distroless/nodejs26-debian13:nonroot` (the other images) has the
    fix: the digest in each image's Dockerfile, by Dependabot's pull request,
    or by hand while the new digest is younger than the 7 days Dependabot waits;
  - an npm package under `/app`: a floor in `overrides` in
    `pnpm-workspace.yaml`;
  - a Debian package that no newer base image has the fix of yet: in the auth
    server's image, `apt-get update && apt-get install -y --only-upgrade
    <package>` in the final stage of its Dockerfile. The other images have no
    package manager, so they wait for the next digest of their base.

  Node.js itself, and the packages inside the base image's own npm, move only
  with the base image. Reject the stopped version's staged npm packages and
  delete its draft release, as under Rollback.

- **It does not reach QAuth:** record it in ENOCSI, in that repository's
  Choices, as an accepted risk with why and until when. Then use "Re-run failed
  jobs": it scans the same digests again, and the release goes on.

**There was no verdict** (any other failure). Look for a missing or wrong token,
an image that has no repository in ENOCSI, an ENOCSI that did not answer, no
result in 15 minutes, or a scan that a newer run of `image-scan` cancelled while
it waited. Put that right, then use "Re-run failed jobs".

While it is on, the same scan runs every Monday on the images of the latest
release. When ENOCSI blocks one then, the fix is a patch release.

## Rollback

Never unpublish: a version once seen must stay resolvable for whoever pinned it.

- **A bad package version:** deprecate it, then release a fixed QAuth version.
  For example, `npm deprecate '@qauth-labs/resource-guard@0.2.0' 'Broken; use 0.2.1.'`.
- **A bad `latest` or `next`:** point the dist-tag back at the previous good
  version, for example
  `npm dist-tag add '@qauth-labs/resource-guard@0.1.9' latest`.
- **A staged package you do not want:** reject it on npmjs.com instead of
  approving it, and delete the draft release.
- **A bad image:** deployments pin digests, so announce the previous good
  digest; a published tag is never moved to different content.
- **A bad `qauth` command:** say so in the release's text, and release a fixed
  QAuth version. Never replace the file on a published release: its digest and
  its provenance name the first one.
