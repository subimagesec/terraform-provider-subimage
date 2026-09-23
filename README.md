# Terraform Provider for SubImage

Terraform provider for the [SubImage](https://subimage.io) security platform.

Built with Go and the Terraform Plugin Framework, using the [public REST API](https://docs.subimage.io/api/openapi-public.json) and WorkOS machine-to-machine credentials.

## Status

Pre-release: `subimage_custom_rule` supports create, read, update, delete, import, and drift detection. It manages rule definitions, not the asynchronous evaluation of findings. No Registry release is available yet, and live-tenant validation remains a release prerequisite.

## Configuration

Set `SUBIMAGE_BASE_URL` to the target tenant's origin (without `/api`), plus `SUBIMAGE_CLIENT_ID` and `SUBIMAGE_CLIENT_SECRET` for an operator or admin M2M application. `SUBIMAGE_AUTH_URL` optionally overrides `https://auth.subimage.io`. Explicit provider attributes take precedence over environment variables. URLs must use HTTPS, except loopback URLs for local development.

See the generated [provider reference](docs/index.md), [custom-rule reference](docs/resources/custom_rule.md), and [examples](examples). Keep credentials out of checked-in configuration. Terraform's `sensitive` flag hides display output; it does not encrypt saved plans or state. Rule definitions and queries are stored in state, so protect these artifacts and avoid putting secrets in rule content or debug logs.

Rule IDs are immutable; changing an ID replaces the rule. Existing IDs must be imported explicitly. Removing a rule outside Terraform causes the next plan to propose recreation. Deleting a definition does not wait for findings cleanup; that happens on the next Findings sync.

The client renews tokens, rejects redirects, and bounds requests to 30 seconds (90 seconds for a complete operation). Only reads retry transient HTTP failures, up to three attempts. Writes are never automatically replayed. After an interrupted create, check whether the ID exists and import it before retrying. Error diagnostics omit response bodies to avoid exposing credentials or tenant data.

## Development

Requirements: Go 1.26+ (the pinned Go 1.27.1 toolchain downloads automatically); Terraform 1.13+ for acceptance tests and documentation generation. CI tests Terraform 1.13.5 and 1.16.4.

```sh
make check
make testacc
make generate
make vulncheck
```

`make testacc` runs the real Terraform CLI against an isolated local HTTP fixture with synthetic data; it does not contact a tenant or require credentials. Tests cover CRUD, import, replacement, defaults, drift, out-of-band deletion, conflicts, and failed reads. Client tests cover token reuse and renewal, cancellation, redirects, retries, response limits, and redacted errors. This verifies provider behavior, not live API compatibility or Cypher execution.

`make generate` formats examples and regenerates Registry documentation with a pinned `tfplugindocs` version. CI checks for documentation drift and reachable dependency vulnerabilities, and builds unsigned release snapshots for every supported platform without publishing them.

To try an unreleased build, run `go install .` and configure a [Terraform development override](https://developer.hashicorp.com/terraform/cli/config/config-file#development-overrides-for-provider-developers) for `subimagesec/subimage` pointing to your Go binary directory. Use only an explicitly approved disposable tenant for live testing; applying the example creates a real rule.

## Release setup

Releases run only after approval through the repository's `release` environment.
Configure that environment with required maintainers as reviewers and store
these secrets there: `GPG_PRIVATE_KEY`, `GPG_FINGERPRINT`, and
`GPG_PASSPHRASE`. Version tags use the `vMAJOR.MINOR.PATCH` format.

Keep signing credentials in the environment, not repository-wide secrets.
Review the tagged commit before approving a release; tag rules prevent deletion
and rewrites, but do not restrict tag creation. The release runs `make check`
before importing the signing key. GoReleaser passes the signing passphrase to
GPG through standard input, not command-line arguments.

## License

Apache License 2.0. See [LICENSE](LICENSE).
