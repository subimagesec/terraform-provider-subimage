GO ?= go

.PHONY: build check fmt generate lint test testacc

build:
	$(GO) build ./...

fmt:
	test -z "$$($(GO)fmt -l .)"

lint:
	$(GO) vet ./...

test:
	$(GO) test ./...

testacc:
	TF_ACC=1 $(GO) test ./... -v -timeout 120m

generate:
	$(GO) generate ./...

check: fmt lint test build
