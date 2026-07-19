GO ?= go

STATICCHECK_VERSION ?= v0.7.0
GOSEC_VERSION      ?= v2.28.0
GOVULNCHECK_VERSION ?= v1.6.0

# gosec exclusions, each deliberate (see ARCHITECTURE.md, static analysis):
#   G104 best-effort cleanup errors (Close/Sync/Remove on error paths)
#   G301/G306 scaffolded config files/dirs are world-readable by design;
#             secrets are banned from the config by validation, and every
#             secret-bearing file is created 0600 through explicit modes
#   G304 file paths come from operator config/flags; that is the product
GOSEC_EXCLUDE = G104,G301,G304,G306

.PHONY: build test vet fmt-check staticcheck gosec govulncheck check e2e e2e-up e2e-down clean

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o certfleet ./cmd/certfleet

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

staticcheck:
	$(GO) run honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) ./...

gosec:
	$(GO) run github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION) -quiet -exclude=$(GOSEC_EXCLUDE) ./...

govulncheck:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

check: fmt-check vet staticcheck gosec govulncheck test

e2e-up:
	docker compose -f test/e2e/docker-compose.yaml up -d --wait

e2e: e2e-up
	$(GO) test -tags e2e -count=1 ./test/e2e/; status=$$?; \
	docker compose -f test/e2e/docker-compose.yaml down; exit $$status

e2e-down:
	docker compose -f test/e2e/docker-compose.yaml down

clean:
	rm -f certfleet
