package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/subimagesec/terraform-provider-subimage/internal/provider"
)

var version = "dev"

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "run the provider with Terraform protocol debugging enabled")
	flag.Parse()

	ctx := context.Background()
	if err := providerserver.Serve(ctx, provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/subimagesec/subimage",
		Debug:   debug,
	}); err != nil {
		log.Fatal(err)
	}
}
