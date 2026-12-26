# The only credential of a type.
data "subimage_credential" "github" {
  type = "github.app"
}

# One of several credentials of a type.
data "subimage_credential" "aws" {
  type = "aws.scan_role"
  name = "Production accounts"
}
