# An outpost in a self-managed cluster, which signs in with a workload identity.
resource "subimage_outpost_identity" "example" {
  name   = "prod"
  issuer = "https://oidc.example.com"
}

resource "subimage_outpost" "cluster" {
  hostname = subimage_outpost_identity.example.outpost_hostname
  target = {
    kind = "self_managed_cluster"
    name = "prod"
  }
}

# An outpost in front of one server.
resource "subimage_outpost" "server" {
  hostname = "example-jamf-outpost"
  target = {
    kind = "server"
    url  = "https://jamf.example.com"
  }
}
