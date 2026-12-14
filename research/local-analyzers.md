# Local analyzer coverage and candidates

## Integrated

| Engine | Input | Verified behavior |
|---|---|---|
| OSV-Scanner | Supported lockfiles and Linux package inventories | Offline advisory matching with prepared public databases. Package groups fold in the project and server reports. |
| zizmor | GitHub Actions workflow YAML and local action definitions | Native Windows x64, Linux x86-64 and macOS builds, pinned version 1.33.1. A fixture with broad token rights and an action tag reports the rights finding and a single tag finding after native deduplication. Narrowing rights, pinning the action and turning off credential persistence fixes the fixture. The audit runs with online checks, project configuration and ignore directives disabled. [Audits](https://docs.zizmor.sh/audits/) |
| Trivy | Single-image Docker and OCI tar archives | Native Windows x64, Linux x86-64 and macOS builds, pinned version 0.77.0. With the local advisory DB, synthetic Debian archives in both formats match known CVEs for an older OpenSSL package. The same advisory and package version from the two archives creates one row with both locations. A newer fixture no longer matches the specific CVE under test. Missing DB, unsupported inventory, bad archives and stale data affect coverage status. [Image analysis](https://trivy.dev/docs/latest/guide/target/container_image/) |

Both analyzers use the existing project scan. Trivy does not require the Docker daemon. Its package analysis can differ from Hadolint's build recipe analysis and the server scan's runtime settings because the inputs represent different stages. Follow the [build instructions](../scripts/BUILD.md) for reproducing the tool setup. The static rule catalog excludes findings derived from external tool databases.

The project scan now reviews local build artifacts and selected object lookup patterns in Python and Express handlers. Package groups expose lockfile and image evidence, npm relationship when known, and fix versions returned by the advisory. The desktop compares the current report to the last complete report for the same folder and settings. The comparison lives in memory and preserves incomplete coverage when rendering the delta.

## Candidates

| Priority | Candidate | Additional input and coverage | Acceptance test |
|---|---|---|---|
| 1 | Reuse an approved baseline across sessions and in CI | Add an explicit workflow for reviewing and retaining an approved baseline outside the scanned project. | Compare the same commit in the CLI and Windows app, and verify that scanner settings and advisory DB versions are preserved with the baseline. |
| 2 | Scan rendered Kubernetes manifests and Terraform plans against local policies | Rendered manifests and saved JSON plans expose defaults and overrides that local source may not contain. Evaluate deployment risks such as missing workload resource limits or wildcard cloud permissions. | Compare the repository defaults with a rendered fixture that overrides them, and a corrected render that removes the effective risk. |
| 3 | Audit service exposure and maintenance status per authorized Linux inventory | Read-only inventory of local listening interfaces and services, plus maintenance status for actual OS releases. Show local bindings and public reachability as distinct measurements. | Compare a private service bound to loopback with the same service bound to all interfaces, and check that unknown distribution status is represented as unknown. |
| 4 | Verify container build provenance | Locally saved digest and signed provenance tied to the image and a configured trusted builder. | Confirm a trusted match and flag a modified image or an attestation from a different builder. |

Assess any later engine by additional confirmed findings, false positives and coverage gaps before enabling it in the default folder scan.
