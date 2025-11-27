.PHONY: all build install clean test lint help

BINARY_NAME=scanvoy
INSTALL_PATH=/usr/local/bin
GO=go
GOFLAGS=-v

all: build

build:
	@echo "Building $(BINARY_NAME)..."
	$(GO) build $(GOFLAGS) -o $(BINARY_NAME) ./cmd/scanvoy
	@echo "Build complete: $(BINARY_NAME)"

install: build
	@echo "Installing $(BINARY_NAME) to $(INSTALL_PATH)..."
	sudo install -m 755 $(BINARY_NAME) $(INSTALL_PATH)/$(BINARY_NAME)
	@echo "Installation complete"

clean:
	@echo "Cleaning build artifacts..."
	rm -f $(BINARY_NAME)
	$(GO) clean
	@echo "Clean complete"

test:
	@echo "Running tests..."
	$(GO) test -v ./...

lint:
	@echo "Running linters..."
	@command -v golangci-lint >/dev/null 2>&1 || { echo "golangci-lint not installed. Install with: go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest"; exit 1; }
	golangci-lint run ./...

fmt:
	@echo "Formatting code..."
	$(GO) fmt ./...

vet:
	@echo "Running go vet..."
	$(GO) vet ./...

deps:
	@echo "Downloading dependencies..."
	$(GO) mod download
	$(GO) mod tidy

run: build
	@echo "Running $(BINARY_NAME)..."
	./$(BINARY_NAME)

help:
	@echo "Scanvoy Makefile targets:"
	@echo "  build     - Build the binary"
	@echo "  install   - Install to $(INSTALL_PATH) (requires sudo)"
	@echo "  clean     - Remove build artifacts"
	@echo "  test      - Run tests"
	@echo "  lint      - Run linters"
	@echo "  fmt       - Format code"
	@echo "  vet       - Run go vet"
	@echo "  deps      - Download and tidy dependencies"
	@echo "  run       - Build and run"
	@echo "  help      - Show this help"
