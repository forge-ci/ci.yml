# npm-publish

Publishes one npm package with OIDC trusted publishing and SLSA provenance
from a GitHub-hosted runner. It is the publish half of REL-013's "build on
forge, publish on a hosted side job" shape
([docs/policy-general.md](../../docs/policy-general.md#npm-publishes-from-a-github-hosted-side-job-rel-013)).

Builds stay on forge-ci. Only the publish step moves, because npm imposes two
constraints that no runner change can work around:

- npm rejects provenance from self-hosted runners (`E422 ... Only
  "github-hosted" runners are supported when publishing with provenance`).
  Trusted publishing always attaches provenance.
- npm derives the OIDC audience (`npm:<registry host>`) and the token-exchange
  URL from its `registry` setting. A proxied `npm_config_registry`, such as a
  forge node cache, fails with `ENEEDAUTH`.

## Usage

```yaml
jobs:
  build:
    runs-on: ${{ fromJSON(needs.route.outputs.runs-on) }}   # forge-ci, as usual
    steps:
      - uses: actions/checkout@<sha>
      - run: npm pack --pack-destination dist
      - uses: actions/upload-artifact@<sha>
        with: { name: npm-tarball, path: dist/*.tgz }

  publish-npm:
    needs: build
    runs-on: ubuntu-24.04          # literal GitHub-hosted label (REL-013a)
    environment: release           # whatever the npm trusted publisher names
    permissions:
      contents: read
      id-token: write              # REL-013b
    steps:
      - uses: actions/download-artifact@<sha>
        with: { name: npm-tarball, path: dist }
      - id: tgz
        run: echo "path=$(ls dist/*.tgz)" >> "$GITHUB_OUTPUT"
      - uses: forge-ci/ci.yml/actions/npm-publish@<sha>
        with:
          package: ${{ steps.tgz.outputs.path }}
          environment: release
```

Configure the package's trusted publisher on npmjs.com (package -> Settings
-> Trusted publishing -> GitHub Actions) with the caller's organization,
repository, workflow filename and environment. Because this is a composite
action, the caller's workflow is the OIDC identity. No reusable-workflow
claims are involved.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `package` | (required) | A package directory containing `package.json`, or a prebuilt `.tgz` from `npm pack`. |
| `dist-tag` | `latest` | npm dist-tag (`--tag`). |
| `access` | `public` | `--access` level. |
| `npm-version` | `11.12.1` | npm to install first; trusted publishing needs >= 11.5.1. |
| `environment` | empty | The job's deployment environment name. It is only used to print the trusted-publisher identity when the exchange fails, because GitHub exposes no variable for it. |

## Behaviour

The action runs `actions/setup-node` (Node 24) **without** `registry-url`.
With `registry-url` and no token, setup-node writes a placeholder
`NODE_AUTH_TOKEN`, and npm sends that instead of using OIDC (E404). The
action then installs the pinned npm and runs `npm_publish.py`, a
standard-library helper tested in `ci_lint/tests/test_npm_publish_action.py`.
The helper does the following, in order:

1. It fails fast unless `RUNNER_ENVIRONMENT` is `github-hosted`, citing REL-013.
2. It fails fast when `ACTIONS_ID_TOKEN_REQUEST_URL` is unset, which means the
   job lacks `id-token: write`.
3. It reads `name` and `version` from `package.json`, or from the `.tgz`'s
   top-level `<dir>/package.json`.
4. It skips with exit 0 when `https://registry.npmjs.org/<name>/<version>`
   already returns 200, so re-dispatching a release is safe.
5. It checks `npm --version` >= 11.5.1, then runs `npm publish <package>
   --access <access> --tag <dist-tag>` with `NPM_CONFIG_LOGLEVEL=verbose`.
   Every npm call carries `--registry https://registry.npmjs.org/`. The
   publish environment drops `npm_config_registry` and a placeholder
   `NODE_AUTH_TOKEN`.
6. On an OIDC/`ENEEDAUTH`/E404 failure, it prints the trusted-publisher
   identity this job presents (package, organization, repository, workflow
   filename, environment) and writes it to the step summary.
7. After a successful publish, it polls the version URL with a 5-30 s
   backoff for up to 300 s. The registry has taken about 3 minutes to serve a
   new version. If the version never appears, the step fails loudly.

Run it on a Linux or macOS GitHub-hosted runner. The helper is started with
`python3`.
