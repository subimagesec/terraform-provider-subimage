# Only an outpost can reach this server, so Subimage saves the credential as
# unverified.
resource "subimage_credential" "github_server" {
  type              = "github.pat"
  secret_wo         = var.github_token
  secret_wo_version = 1
  settings = {
    api_url = "https://github.example.com/api/graphql"
  }
}

resource "subimage_configuration" "github_server" {
  type           = "github.orgs"
  credential_ids = { read = subimage_credential.github_server.id }
  outpost_id     = subimage_outpost.github_server.id
}

# Subimage reaches the server through the outpost of the configuration, so the
# verification has to come after it.
resource "subimage_credential_verification" "github_server" {
  credential_id = subimage_credential.github_server.id
  change_id     = subimage_credential.github_server.change_id
  depends_on    = [subimage_configuration.github_server]
}
