# Terraform provider for Subimage

Manage [Subimage](https://subimage.io) with Terraform: what Subimage reads, the credentials that it uses, and your own security rules.

This provider is in early development and has no resources yet.

## Develop the provider

You need Go 1.26 or later.

To check a change before you open a pull request, run `make check`. It checks formatting, runs `go vet`, tests, and builds the provider. To scan the Git history for secrets, run `make secrets`.

The API client in `internal/client/api` is generated from Subimage's public API specification. To update both, run `make update-spec`. When a resource needs more of the API, add its path to `internal/tools/updatespec/main.go` first.

There are no acceptance tests yet. The first resource adds them, and `make testacc` will run them with Terraform.

## Release the provider

A maintainer pushes a tag in the form `vMAJOR.MINOR.PATCH`, and another maintainer approves the run in the `release` environment. The workflow then runs the checks, signs the checksums, and creates the release.

The `release` environment holds the signing key in three secrets: `GPG_PRIVATE_KEY`, `GPG_FINGERPRINT`, and `GPG_PASSPHRASE`. Keep them there, and not in the repository's own secrets.

## License

Apache License 2.0. See [LICENSE](LICENSE).
