GO ?= go

.PHONY: build test vet e2e e2e-up e2e-down clean

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o certfleet ./cmd/certfleet

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

e2e-up:
	docker compose -f test/e2e/docker-compose.yaml up -d --wait

e2e: e2e-up
	$(GO) test -tags e2e -count=1 ./test/e2e/; status=$$?; \
	docker compose -f test/e2e/docker-compose.yaml down; exit $$status

e2e-down:
	docker compose -f test/e2e/docker-compose.yaml down

clean:
	rm -f certfleet
