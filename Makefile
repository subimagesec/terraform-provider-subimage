GO ?= go
GITLEAKS_VERSION ?= v8.30.1

.PHONY: build check fmt generate lint secrets tidy test testacc update-spec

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

update-spec:
	$(GO) run ./internal/tools/updatespec
	$(MAKE) generate

check: fmt lint tidy test build
