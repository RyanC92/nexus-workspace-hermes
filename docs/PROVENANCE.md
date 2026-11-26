# Image provenance — current limits

**Do not treat NEXUS images as signed artifacts today.** There is no cosign
signature, no keyless OIDC identity, and no in-toto/SLSA attestation. This note
records what exists now and what an operator can actually verify.

## What exists

| Evidence | Where | Blocking? |
| --- | --- | --- |
| `VERSION` file (`0.1.0`) | repository and `/srv/nexus/VERSION` in the image | yes (reviewed) |
| OCI labels `org.opencontainers.image.version` / `.revision` | image config | yes (CI build args) |
| `GIT_SHA` build arg = `github.sha` | CI `Resolve image version` step | yes |
| Image tags `ci`, `<sha>`, `<version>` | CI build (load only, not pushed) | yes |
| Trivy HIGH/CRITICAL scan (fixable) | CI `container` job | yes |
| SPDX SBOM artifact `nexus-workspace.spdx.json` | `anchore/sbom-action` | no (`continue-on-error`) |
| Hash-pinned dependencies | `requirements.lock` | yes |

The SBOM is informational: it is produced after the Trivy scan and does not
fail the pipeline. A missing SBOM is not a release blocker yet, but record it
if it is absent.

## What does NOT exist

- No cosign signing (`cosign sign` / keyless OIDC) and no signature
  verification step.
- No SLSA provenance or in-toto attestation.
- No registry push or digest pinning by CI; the workflow loads the image into
  the runner only. A deployer must build or push it and record the resulting
  digest.
- No reproducible-build guarantee. The base image and Debian packages are
  resolved at build time.

Do not claim "signed", "attested" or "verified image" in release notes until
those controls land.

## What an operator can verify today

```sh
# Labels baked into the image
docker image inspect nexus-workspace:0.1.0 \
  --format '{{json .Config.Labels}}' | python3 -m json.tool

# Version file inside the image
docker run --rm --entrypoint cat nexus-workspace:0.1.0 /srv/nexus/VERSION

# SBOM/scan evidence from the CI run that built the image
gh run view <run-id> --log
```

Record the commit SHA, `VERSION`, image tag, and (after any push) the digest
in the release sign-off in `docs/RELEASE.md`.

## Day 2 roadmap

1. Push images to a registry and pin deployments by digest.
2. Sign with cosign (keyless via CI OIDC) and verify in the deploy job.
3. Emit SLSA provenance and store it with the image.
4. Make SBOM generation blocking only after a retention/verification policy is
   in place.
