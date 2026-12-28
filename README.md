# Terraform provider for Subimage

Manage [Subimage](https://subimage.io) with Terraform: what Subimage reads, the credentials that it uses, and your own security rules.

This provider isn't in the Terraform Registry, and its resources can change from one version to the next.

The provider has the following resources:

| Resource | What it manages |
|---|---|
| [`subimage_configuration`](docs/resources/configuration.md) | A configuration, which tells Subimage which Kubernetes clusters to read, and which outposts reach them. |
| [`subimage_credential`](docs/resources/credential.md) | A credential that Subimage uses to read a provider. |
| [`subimage_credential_verification`](docs/resources/credential_verification.md) | A check that a credential works, before a configuration uses it. |
| [`subimage_custom_rule`](docs/resources/custom_rule.md) | A security rule that you write in Cypher. |
| [`subimage_outpost`](docs/resources/outpost.md) | An outpost, which lets Subimage reach a cluster or a server in a private network. |
| [`subimage_outpost_identity`](docs/resources/outpost_identity.md) | The workload identity that an outpost signs in with, instead of a stored secret. |

The provider also has the following data sources:

| Data source | What it reads |
|---|---|
| [`subimage_credential`](docs/data-sources/credential.md) | A credential that exists. |
| [`subimage_credential_setup`](docs/data-sources/credential_setup.md) | What you need to set up a credential type at its provider. |

## Use the provider

You need Terraform 1.11 or later, and a [Subimage API client](docs/index.md#sign-in) with the role that your resources need.

To use the provider, follow these steps:

1. Get the provider's zip file for each system that runs Terraform, such as `terraform-provider-subimage_VERSION_darwin_arm64.zip` for a Mac with Apple silicon and `terraform-provider-subimage_VERSION_linux_amd64.zip` for CI, from Subimage.

1. Without unpacking the files, move them to the folder where Terraform looks for local providers:

   ```shell
   PLUGINS=~/.terraform.d/plugins/registry.terraform.io/subimagesec/subimage
   mkdir -p "$PLUGINS"
   mv terraform-provider-subimage_*.zip "$PLUGINS"
   ```

   In CI, run the same commands before `terraform init`.

1. Set the client ID and the client secret:

   ```shell
   export SUBIMAGE_CLIENT_ID="YOUR_CLIENT_ID"
   export SUBIMAGE_CLIENT_SECRET="YOUR_CLIENT_SECRET"
   ```

   Replace `YOUR_CLIENT_ID` and `YOUR_CLIENT_SECRET` with the values of your API client.

1. Add the provider to your Terraform code:

   ```terraform
   terraform {
     required_version = ">= 1.11"

     required_providers {
       subimage = {
         source  = "subimagesec/subimage"
         version = "VERSION"
       }
     }
   }

   provider "subimage" {
     endpoint = "https://example.subimage.io"
   }
   ```

   Replace `VERSION` with the version in the zip file's name, such as `0.1.0-beta.1`, and `https://example.subimage.io` with the address of your tenant. Terraform finds a beta version only when your code names that exact version, so add the `version` line to any example that you copy.

1. Add a resource. To start with a custom rule, copy the example from the [`subimage_custom_rule`](docs/resources/custom_rule.md) page.

1. To install the provider, run `terraform init`.

1. If more than one system runs your code, add each system's checksum to the `.terraform.lock.hcl` file. The following command adds Linux and a Mac with Apple silicon:

   ```shell
   terraform providers lock -fs-mirror="$HOME/.terraform.d/plugins" \
     -platform=linux_amd64 -platform=darwin_arm64 subimagesec/subimage
   ```

1. To see what Terraform would change, run `terraform plan`.

To connect a Kubernetes cluster, start from the [`examples/kubernetes-cluster`](examples/kubernetes-cluster/main.tf) example. To manage items that your tenant already has, see [Import an existing setup](docs/guides/import-existing-setup.md).

For every setting and environment variable, see [Subimage provider](docs/index.md).

## Develop the provider

You need Go 1.26 or later, and Terraform 1.11 or later.

To check a change before you open a pull request, run `make check`. It checks formatting, runs `go vet`, tests, and builds the provider. To scan the Git history for secrets, run `make secrets`.

The API client in `internal/client/api` is generated from Subimage's public API specification. To update both, run `make update-spec`. When a resource needs more of the API, add its path to `internal/tools/updatespec/main.go` first.

The tests in `make check` run Terraform against a fake API that the test starts. To also run the acceptance tests, which create and delete items in a real tenant, set the `SUBIMAGE_` environment variables for a test tenant and run `make testacc`. Everything that they create has a name that starts with `tf-acc-`.

The pages in `docs` are generated from the resources' descriptions, `examples`, and `templates`. To update them, run `make docs`.

## Release the provider

A maintainer pushes a tag in the form `vMAJOR.MINOR.PATCH`, or `vMAJOR.MINOR.PATCH-beta.NUMBER` for a beta, and another maintainer approves the run in the `release` environment. The workflow then runs the checks, signs the checksums, and creates the release.

The `release` environment holds the signing key in three secrets: `GPG_PRIVATE_KEY`, `GPG_FINGERPRINT`, and `GPG_PASSPHRASE`. Don't add them to the repository's own secrets.

## License

Apache License 2.0. See [LICENSE](LICENSE).
