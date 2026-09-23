GO ?= go
TFPLUGINDOCS = $(GO) run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs@v0.25.0

.PHONY: build check docs-check fmt generate lint tidy test testacc vulncheck

build:
	$(GO) build ./...

fmt:
	@out="$$(gofmt -l .)" && test -z "$$out" || { echo "$$out"; exit 1; }

lint:
	$(GO) vet ./...

test:
	$(GO) test ./...

testacc:
	TF_ACC=1 $(GO) test ./... -v -count=1 -timeout 10m

vulncheck:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@v1.8.0 ./...

tidy:
	$(GO) mod tidy -diff

generate:
	terraform fmt -recursive examples
	$(TFPLUGINDOCS) generate --provider-name subimage --rendered-provider-name SubImage

docs-check: generate
	$(TFPLUGINDOCS) validate --provider-name subimage
	git diff --exit-code -- docs examples
	@test -z "$$(git ls-files --others --exclude-standard -- docs examples)" || { echo "Untracked documentation or examples; generate and commit them."; exit 1; }

check: fmt lint tidy test build
