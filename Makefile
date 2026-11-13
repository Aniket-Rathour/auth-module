.PHONY: test race vet fmt check lint vuln cover fuzz keys test-redis test-postgres test-integration check-all db-up db-down demo

COMPOSE   ?= docker compose
PG_URL    ?= postgres://auth:authdev@127.0.0.1:55432/auth?sslmode=disable
REDIS_ADDR ?= 127.0.0.1:56379
# Every Go module in this repository. The root has no database or Redis dependency; the others do.
MODULES   := . postgres ratelimit/redislimit/redistest examples/demo

# A fresh clone runs this and gets a green result. No services needed.
test:
	go test ./...

race:
	go test -race -count=1 ./...

vet:
	go vet ./...

fmt:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed on:"; gofmt -l .; exit 1)

# What CI runs for the root module.
check: fmt vet race

# vet and staticcheck in every module.
lint:
	@for m in $(MODULES); do echo "== $$m"; (cd $$m && go vet ./... && go run honnef.co/go/tools/cmd/staticcheck@latest ./...) || exit 1; done

vuln:
	@for m in $(MODULES); do echo "== $$m"; (cd $$m && go run golang.org/x/vuln/cmd/govulncheck@latest ./...) || exit 1; done

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

fuzz:
	go test ./password -run xxx -fuzz FuzzVerify -fuzztime 30s
	go test ./token -run xxx -fuzz FuzzVerify -fuzztime 30s
	go test . -run xxx -fuzz FuzzNormalizeEmail -fuzztime 30s

# make keys ID=2030-01 writes keys/2030-01.key and keys/2030-01.pub
keys:
	go run ./cmd/authkeygen -id $(ID) -out keys

# Local services (Postgres, Redis, a mail catcher).
db-up:
	$(COMPOSE) up -d --wait

db-down:
	$(COMPOSE) down -v

# Integration tests against real services (run `make db-up` first). They skip themselves if the variables are unset.
test-postgres:
	cd postgres && AUTH_TEST_POSTGRES_URL='$(PG_URL)' go test -race -count=1 ./...

test-redis:
	cd ratelimit/redislimit/redistest && AUTH_TEST_REDIS_ADDR='$(REDIS_ADDR)' go test -race -count=1 ./...

test-integration: test-postgres test-redis

# Everything, in every module.
check-all: check lint test-integration
	cd examples/demo && go build -o /dev/null .

# Run the demo server against the local services (make db-up first). Ephemeral signing key, console is not used: mail goes to Mailpit.
demo:
	cd examples/demo && DATABASE_URL='$(PG_URL)' REDIS_URL='redis://$(REDIS_ADDR)/0' AUTH_MIGRATE=true AUTH_INSECURE_DEV=true AUTH_DEV_EPHEMERAL_KEY=true \
	  AUTH_ISSUER=demo AUTH_AUDIENCE=demo-api AUTH_MAILER=smtp SMTP_HOST=127.0.0.1 SMTP_PORT=51025 SMTP_TLS=none MAIL_FROM=no-reply@example.com \
	  AUTH_LISTEN=127.0.0.1:8080 go run .
