resource "subimage_outpost_identity" "example" {
  name   = "prod"
  issuer = "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
}
