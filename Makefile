BINARY := llm-hasher
BUILD_DIR := .build
GO := go
GOFLAGS := -ldflags="-s -w"

.PHONY: build run setup test clean docker-up docker-down

## build: compile the binary
build:
	mkdir -p $(BUILD_DIR)
	$(GO) build $(GOFLAGS) -o $(BUILD_DIR)/$(BINARY) ./cmd/llm-hasher

## run: build and run with default config
run: build
	CONFIG_PATH=configs/config.yaml $(BUILD_DIR)/$(BINARY)

## setup: copy the default config and build the binary
setup:
	@if [ ! -f configs/config.yaml ]; then \
		cp configs/config.example.yaml configs/config.yaml; \
		echo "==> Created configs/config.yaml (edit as needed)"; \
	fi
	@mkdir -p data
	@$(MAKE) build

## test: run all tests
test:
	$(GO) test ./...

## test-verbose: run tests with output
test-verbose:
	$(GO) test -v ./...

## lint: run go vet
lint:
	$(GO) vet ./...

## clean: remove build artifacts
clean:
	rm -rf $(BUILD_DIR)

## docker-up: build and start the default DistilBERT stack
docker-up:
	docker compose up -d --build
	@echo "Readiness: curl http://localhost:8080/readyz"

## docker-down: stop all services
docker-down:
	docker compose down

## docker-logs: tail service logs
docker-logs:
	docker compose logs -f llm-hasher

help:
	@grep -E '^## ' Makefile | sed 's/## //' | column -t -s ':'
