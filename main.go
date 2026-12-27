package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/subimagesec/terraform-provider-subimage/internal/provider"
)

var version = "dev"

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "run the provider with Terraform protocol debugging enabled")
	flag.Parse()

	ctx := context.Background()
	// Terraform starts the provider without a command. A person can give this one.
	switch command := flag.Arg(0); command {
	case "":
	case "import-blocks":
		if err := provider.WriteImportBlocks(ctx, version, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		return
	default:
		fmt.Fprintf(os.Stderr, "Error: unknown command %q. The only command is import-blocks.\n", command)
		os.Exit(2)
	}
	if err := providerserver.Serve(ctx, provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/subimagesec/subimage",
		Debug:   debug,
	}); err != nil {
		log.Fatal(err)
	}
}
