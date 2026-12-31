package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6/tf6server"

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
	var options []tf6server.ServeOpt
	if debug {
		options = append(options, tf6server.WithManagedDebug())
	}
	if err := tf6server.Serve("registry.terraform.io/subimagesec/subimage", provider.NewServer(version), options...); err != nil {
		log.Fatal(err)
	}
}
