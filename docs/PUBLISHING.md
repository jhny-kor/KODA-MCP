# Publishing KODA

The public Docker image runs the stdio server. The existing [offline deployment](../deploy/README-airgap.ko.md) has a separate Dockerfile, HTTP authentication and installation process. Its bundle, configuration and credentials stay out of these workflows.

## Use the GitHub Action in another repository

Use a trusted version of KODA. Replace the example release tag below with its reviewed full commit SHA for an immutable reference. The example requires the release tag to exist in the published repository.

```yaml
name: KODA review

on: pull_request
permissions:
  contents: read

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: jhny-kor/KODA-MCP@v0.4.0
        id: review
        with:
          standard: all
          format: html
      - name: Save the review
        if: always() && steps.review.outputs.report-path != ''
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: koda-review
          path: ${{ steps.review.outputs.report-path }}
          retention-days: 7
          if-no-files-found: error
```

On Linux, the action creates a temporary Python 3.12 environment and installs the locked wheels. Setup needs network access. The scanner reads the checkout as data. Use a separate review job with no repository build steps or secrets. Avoid `uses: ./` on an untrusted checkout. [GitHub secure use guidance](https://docs.github.com/en/actions/reference/security/secure-use)

| Input | Default | Effect |
| --- | --- | --- |
| `base` | PR base SHA, empty for other events | Compares that local revision with the checkout. Set `base: ''` for a full scan. Git history must include the base. |
| `standard` | `sw-dev-security-49` | Selects a supported standard. Use `all` to include all mappings. |
| `format` | `markdown` | Saves one report as `markdown`, `html`, `sarif`, `json` or `text`. |
| `max-findings` | `50` | Requests 1 to 200 detailed findings. Check the coverage and truncation fields. |
| `fail-on` | `never` | Select `info`, `low`, `medium`, `high` or `critical` to fail on findings at that severity or higher. Comparisons check the current side, including persistent findings. |

KODA appends a Markdown summary to the job and exposes a temporary `report-path`. The upload step is optional. Review filenames and evidence before sharing reports. JSON can include masked source snippets. To retain SARIF, select `format: sarif` and use the same artifact step. Import into [GitHub code scanning](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file) is separate and may require additional permissions.

By default a finding leaves the job successful. Invalid inputs and evaluation errors fail the step. A successful run with no changed files has no inspection coverage. A comparison with changes limited to excluded folders or unsupported formats reports `outside_review_scope` and `not_evaluated`. It exits successfully in advisory mode and fails with an explicit threshold. Review skipped paths and before/after coverage even on successful runs.

## Test the public image locally

Run from this repository to build the image. Use a trusted project directory for the optional mount.

```sh
docker build -f deploy/Dockerfile.public -t koda:local .
docker run --rm --network none --read-only --tmpfs /tmp koda:local --version
docker run --rm -i --network none --read-only --tmpfs /tmp koda:local
```

The last command waits for MCP messages on stdin. To allow an MCP client to request local scans, mount just the approved project and add `--root /workspace`. For example, run the following from the directory you want to review.

```sh
docker run --rm -i --network none --read-only --tmpfs /tmp \
  -v "$PWD:/workspace:ro" koda:local --root /workspace

docker run --rm --network none --read-only --tmpfs /tmp \
  --user "$(id -u):$(id -g)" -v "$PWD:/workspace:ro" \
  --entrypoint koda koda:local compare --base HEAD --format markdown
```

The default container user is `10001:10001`. For owner-only files or Git ownership checks, use the checkout owner's non-root UID and GID. The build uses a digest-pinned Python base and hashed Python wheels for both Linux architectures. Debian supplies Git at build time. The Dockerfile-specific allowlist excludes local configs, bundles, test reports and Git history.

## Release a reviewed version

The GitHub README uses local paths so the offline bundle can open its guides. PyPI uses [a separate description](PYPI.md) with absolute links. Before publishing, check both the wheel and source distribution, including the description links. PyPI keeps the [metadata from the first upload for each version](https://docs.pypi.org/api/json/#get-a-project).

1. Confirm the version, sources, release notes and example reports are ready. A push to `main` runs tests on Python 3.10 and 3.12 and builds the public image. Pull requests only get syntax checks, so run full tests in a trusted environment before merging.
2. Protect `main`, release tags and the `pypi`, `ghcr` and `github-pages` environments. Restrict environment deployments to `main` and configure reviewers as appropriate. The workflows themselves do not configure environment protection rules.
3. For a new package, add a [pending PyPI Trusted Publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/). Use project `koda-mcp-security`, owner `jhny-kor`, repository `KODA-MCP`, workflow `publish-pypi.yml` and environment `pypi`. For an existing package, configure the publisher in project settings. The publish job requests a short-lived [OIDC identity](https://docs.pypi.org/trusted-publishers/using-a-publisher/).
4. Enable GitHub Actions as the [Pages publishing source](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages). Check that `site/` contains only the intended public demonstration and synthetic examples.
5. After approval, tag the reviewed `main` commit as `v<version>`, such as `v0.4.0`. Push that tag. Each package workflow requires the stable version in `pyproject.toml` to match a tag pointing at the dispatched `main` commit. Dispatch from `main` while the tag and branch still match.

Publishing is manual. Select each approved workflow in Actions or use the corresponding command.

| Workflow | Dispatch from the repository | Publication |
| --- | --- | --- |
| Publish to PyPI | `gh workflow run publish-pypi.yml --ref main` | Wheel and source distribution after clean build and tests |
| Publish to GHCR | `gh workflow run publish-docker.yml --ref main` | Linux amd64 and arm64 under the version and `latest` tags |
| Publish sample reports | `gh workflow run pages.yml --ref main` | Static files from `site/` only, independent of the package tag |

For each run, check the deployed commit and the completed job logs. A successful push to GHCR can still leave a new package private. Check its [package settings](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry) and make it public only when release visibility is approved. Verify anonymous access from a clean Docker profile and check the published versions.

```sh
version=0.4.0
image="ghcr.io/jhny-kor/koda-mcp:$version"
profile="$(mktemp -d)"
docker --config "$profile" pull "$image"
docker buildx imagetools inspect "$image"
docker run --rm --network none "$image" --version
uvx --refresh "koda-mcp-security@$version" --version
curl -fsSL https://jhny-kor.github.io/KODA-MCP/ -o /dev/null
```

Open the hosted examples and verify that the report links work at the project subpath. Keep failed channels separate when retrying. PyPI release filenames cannot be reused after publication. [PyPI filename reuse rules](https://docs.pypi.org/publishing/troubleshooting/)
