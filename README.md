# Terraform Provider for SubImage

Terraform provider for the [SubImage](https://subimage.io) security platform.

This repository is in early development. The provider will manage SubImage
configuration through the public REST API, using WorkOS machine-to-machine
credentials and the Terraform Plugin Framework.

## Status

The provider scaffold is not yet functional. Resources will be added only when
their API lifecycle, import identifier, drift behavior, and secret handling are
defined and covered by acceptance tests.

## Development

Requirements: Go 1.25+ for the scaffold checks.

```sh
make check
make test
```

Acceptance tests are not implemented yet. They will use Terraform CLI and
`terraform-plugin-testing`, require a disposable SubImage tenant, and run only
when `TF_ACC=1` is set. CI also validates the GoReleaser configuration and builds
unsigned snapshots for every supported platform without publishing them.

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
