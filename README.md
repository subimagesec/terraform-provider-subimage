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

Requirements: Go 1.25+, Terraform 1.0+, and `terraform-plugin-testing` for
acceptance tests.

```sh
make check
make test
make generate
```

Acceptance tests require a disposable SubImage tenant and are disabled unless
`TF_ACC=1` is set.

## Release setup

Releases run only after approval through the repository's `release` environment.
Configure that environment with required maintainers as reviewers and store
these secrets there: `GPG_PRIVATE_KEY`, `GPG_FINGERPRINT`, and
`GPG_PASSPHRASE`. Version tags use the `vMAJOR.MINOR.PATCH` format.

## License

Apache License 2.0. See [LICENSE](LICENSE).
