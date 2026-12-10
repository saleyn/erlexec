# Publishing a Release

Releases are created by the `Release` workflow (`.github/workflows/release.yaml`).
It runs after a successful push build of `master`, or when started manually. You
release a version by changing its number in `src/erlexec.app.src`; the workflow
does the rest.

## Process

1. **Update the version** in `src/erlexec.app.src`:

   ```erlang
   {vsn, "2.6.9"},
   ```

2. **Commit and push to `master`**:

   ```bash
   git add src/erlexec.app.src
   git commit -m "Bump version to 2.6.9"
   git push origin master
   ```

3. **Wait for the `build` workflow** to pass on that commit. The release only
   starts after a successful `build` run.

4. **The Release workflow then runs these jobs** (in order):

   - `detect`: reads `vsn` from `src/erlexec.app.src` at the built commit. If no
     git tag with that name exists, the version is new and the release proceeds.
     If the tag already exists, the run does nothing.
   - `build-precompiled`: builds the `exec-port` binaries for each platform from
     that commit. Tagging happens after this, so a failed build leaves no tag.
   - `create-tag`: creates the git tag `<vsn>` (no `v` prefix) on that commit and
     pushes it using `RELEASE_PAT`.
   - `create-github-release`: creates a GitHub release for the tag.
   - `publish-to-hex`: publishes the package to Hex.pm. This job runs in the
     `production` environment, so it waits for approval.
   - `Retire prior versions` (a step in the Hex job): deprecates Hex releases
     older than the 5 most recent (`KEEP_RELEASES`).

5. **Failure cleanup**: if the Hex publish fails or is cancelled, the
   `cleanup-on-publish-failure` job deletes the GitHub release and tag it
   created, so the release can be run again.

## Re-running and replacing

- If the version already has a tag, the `detect` job skips the run.
- If the version is on Hex.pm and was published less than an hour ago, the
  publish step replaces it (`--replace`). Older versions are not replaced.

## Manual release

To start a release by hand, run the `Release` workflow with `workflow_dispatch`.
You can pass `version` as an input. If you do, the workflow fails unless it
matches the version in `src/erlexec.app.src`. A manual run still goes through
the same jobs, including the `production` approval for the Hex publish.

Do not create tags by hand. The `create-tag` job creates them, and a tag pushed
by hand does not start the release.

## Setup requirements

### 1. `RELEASE_PAT` secret

`create-tag` and `create-github-release` push the tag and create the release
with a personal access token. The default `GITHUB_TOKEN` can't be used for this,
because a tag or release it creates doesn't start other workflows and GitHub
restricts what it can push.

To create one:

1. Go to Profile → Settings → Developer settings → Personal access tokens → Tokens (classic).
2. Generate a new classic token with the `repo` and `workflow` scopes.
3. In the repository, go to Settings → Secrets and variables → Actions and add a
   repository secret named `RELEASE_PAT` with the token value.

### 2. `HEX_API_KEY` secret

For publishing to Hex.pm, add a repository secret named `HEX_API_KEY` with your
API key from https://hex.pm/users/account/keys.

### 3. `production` environment

The `publish-to-hex` job uses a GitHub environment named `production`. Add
required reviewers to it under Settings → Environments. GitHub creates the
environment on first use with no protection rules, so without reviewers the
publish runs without approval.

## Troubleshooting

- **No release after a version bump:** check that the `build` workflow passed on
  that commit, and that the version in `src/erlexec.app.src` is one that has no
  git tag yet. The Release workflow's summary says which case applies.
- **Tag created but no GitHub release:** check that `RELEASE_PAT` exists and has
  the `repo` scope.
- **Publish waiting or cancelled:** approve the `production` deployment, or
  re-run the workflow after a failure. The failure cleanup removes the tag and
  release first.
- **Publish failed with a bad key:** check that `HEX_API_KEY` is set in the
  repository secrets.
