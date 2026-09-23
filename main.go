package main

import (
	"context"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/subimagesec/terraform-provider-subimage/internal/provider"
)

var version = "dev"

func main() {
	ctx := context.Background()
	if err := providerserver.Serve(ctx, provider.New(version), providerserver.ServeOpts{Address: "registry.terraform.io/subimagesec/subimage"}); err != nil {
		log.Fatal(err)
	}
}
