terraform {
  required_version = ">= 1.11"

  required_providers {
    subimage = {
      source = "subimagesec/subimage"
    }
  }
}

# The client ID and the client secret come from the SUBIMAGE_CLIENT_ID and
# SUBIMAGE_CLIENT_SECRET environment variables.
provider "subimage" {
  endpoint = "https://example.subimage.io"
}
