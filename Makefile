.PHONY: test vet build run

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/nexuswork-plugin-sentry ./cmd/sentry-plugin

run:
	go run ./cmd/sentry-plugin
