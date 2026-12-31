GO ?= go
GITLEAKS_VERSION ?= v8.30.1
TFPLUGINDOCS_VERSION ?= v0.25.0

.PHONY: build check check-spec docs fmt generate lint secrets tidy test testacc update-spec

build:
	$(GO) build ./...

fmt:
	@out="$$(gofmt -l .)" && test -z "$$out" || { echo "$$out"; exit 1; }

lint:
	$(GO) vet ./...

test:
	$(GO) test ./...

testacc:
	TF_ACC=1 $(GO) test ./... -v -timeout 120m

secrets:
	$(GO) run github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION) git --redact --no-banner

tidy:
	$(GO) mod tidy -diff

generate:
	$(GO) generate ./...

docs:
	terraform fmt -recursive examples
	$(GO) run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs@$(TFPLUGINDOCS_VERSION) generate --provider-name subimage --rendered-provider-name Subimage

check-spec:
	$(GO) run ./internal/tools/updatespec -check

update-spec:
	$(GO) run ./internal/tools/updatespec
	$(MAKE) generate

check: fmt lint tidy test build
