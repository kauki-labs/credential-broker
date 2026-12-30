# Releasing

Every merge to `main` produces a SemVer git tag, a GitHub Release and a GHCR image. There is no
manual step. The flow is [`.github/workflows/images.yaml`](../../.github/workflows/images.yaml).

## What a merge does

1. `version` job: `scripts/next_version.py` reads the Conventional Commits since the highest
   reachable `vX.Y.Z` tag. Breaking change: major (minor while 0.x). `feat`: minor. Anything else:
   patch. A commit already contained in a tag (its own or a later one) reports that tag and the run stops, so re-running an older run never re-pushes a released version.
2. `publish` job: builds `.#container-image` with Nix, pushes it to
   `ghcr.io/kauki-labs/credential-broker` as `sha-<12>` and `vX.Y.Z` (one manifest, one digest),
   attests the build provenance. The run summary shows `vX.Y.Z@sha256:...`.
3. `release` job: creates the tag and Release for the merged commit. It runs only after step 2
   succeeded, so no tag points at a missing image.

Failure modes:

| Failure | State left | Recovery |
|---------|-----------|----------|
| Build or push fails | No tag, no Release | Re-run the workflow |
| Tag or Release creation fails after the push | Image tagged `vX.Y.Z`, no git tag | Re-run: the same version is recomputed and the image is re-pushed, then tagged |
| Two merges queue | GitHub keeps only the newest pending run. The dropped run shows cancelled and its commit gets no `sha-` image | The newer run versions all commits since the last tag. A red or cancelled intermediate run is expected |

`vX.Y.Z` in GHCR is authoritative only once the git tag exists; a tag-less `vX.Y.Z` image is an orphan from a failed run and is overwritten by the retry.

There is no `latest` tag. Consumers pin a version resolved to a digest.

## Token and settings (owner)

- The `release` job holds `contents: write` through the per-run `GITHUB_TOKEN`; no other job has
  it, and there is no PAT or deploy key. Tags created with `GITHUB_TOKEN` do not start other
  workflows.
- If a tag ruleset covers `v*`, allow the GitHub Actions app as a bypass actor for creation.
- Repo setting: Actions > Workflow permissions can stay read-only by default; the job sets its own.
- The package must allow this repository's Actions to write to it (Packages > credential-broker >
  Manage Actions access).

## How infra receives the update

The chart still refuses a missing or non-`sha256:` `image.digest`. Infra keeps the version beside
the digest and lets Renovate move both. Rule for infra's `renovate.json` (adjust the file pattern
and keys to the values file that carries the image):

```json
{
  "customManagers": [
    {
      "customType": "regex",
      "managerFilePatterns": ["/values.*\\.ya?ml$/"],
      "matchStrings": [
        "repository: (?<depName>ghcr\\.io/kauki-labs/credential-broker)\\n\\s+version: (?<currentValue>v\\S+)\\n\\s+digest: (?<currentDigest>sha256:[a-f0-9]{64})"
      ],
      "datasourceTemplate": "docker",
      "versioningTemplate": "semver"
    }
  ]
}
```

Renovate opens one PR per new tag with `version` and `digest` updated together. The Renovate
GitHub App needs read access to the package (public package: none).

## Reuse by other services

The Renovate rule matches any values file with `repository` (a GHCR image), `version` and `digest`
on consecutive lines, so one rule in infra covers credential-broker, sandy (`sandyd`) and
agent-memory; only their pins need the `version` key added. Those repos already publish
`sha-<12>` images from `images.yaml`. To get version tags there, copy this repo's
`scripts/next_version.py`, the `version` and `release` jobs, and the `VERSION` tag in the push step.
