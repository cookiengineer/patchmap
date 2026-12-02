SHELL := /bin/bash

.PHONY: all build test race vet fmt clean

all: build

build:
	CGO_ENABLED=0 go build -trimpath -o bin/patchmap ./cmd/patchmap

test:
	CGO_ENABLED=0 go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -w $$(find . -name '*.go')

clean:
	rm -rf bin
