GO ?= go

.PHONY: build check fmt generate lint tidy test testacc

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

tidy:
	$(GO) mod tidy -diff

generate:
	$(GO) generate ./...

check: fmt lint tidy test build
