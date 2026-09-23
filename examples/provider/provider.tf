terraform {
  required_version = ">= 1.13.0"
  required_providers {
    subimage = {
      source = "subimagesec/subimage"
    }
  }
}

provider "subimage" {
  base_url = "https://example.subimage.io"
  # Supply SUBIMAGE_CLIENT_ID and SUBIMAGE_CLIENT_SECRET through the environment.
}
