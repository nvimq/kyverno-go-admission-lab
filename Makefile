.DEFAULT_GOAL := help

CLUSTER_NAME ?= kyverno-lab
IMAGE_NAME ?= docker.io/library/kyverno-lab-webhook:v0.1.0
KYVERNO_CHART_VERSION ?= 3.9.1
export KUBECONFIG ?= $(CURDIR)/.kubeconfig
UNAME_M := $(shell uname -m)
ifeq ($(UNAME_M),x86_64)
	GOARCH ?= amd64
else ifeq ($(UNAME_M),arm64)
	GOARCH ?= arm64
else ifeq ($(UNAME_M),aarch64)
	GOARCH ?= arm64
else
	GOARCH ?= amd64
endif

.PHONY: help prereqs prereqs-lint prereqs-test prereqs-demo test test-unit test-kyverno lint build docker-build cluster install-kyverno apply-policies deploy-webhook demo clean

help: ## Show available Makefile targets
	@awk -F ':.*## ' '/^[a-zA-Z0-9_-]+:.*## / { printf "%s - %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

prereqs: ## Check every tool used by lint, test and demo
	@./scripts/check-prereqs.sh all

prereqs-lint prereqs-test prereqs-demo: prereqs-%:
	@./scripts/check-prereqs.sh $*

lint: prereqs-lint ## Run Go linters, shellcheck, yamllint, hadolint, and actionlint
	@echo "==> Running go vet..."
	go vet ./...
	@echo "==> Running golangci-lint..."
	golangci-lint run ./...
	@echo "==> Running shellcheck..."
	shellcheck scripts/*.sh
	@echo "==> Running yamllint..."
	yamllint .
	@echo "==> Running hadolint..."
	hadolint Dockerfile
	@echo "==> Running actionlint..."
	actionlint

test: prereqs-test test-unit test-kyverno ## Run all offline tests (unit tests + Kyverno CLI tests, no cluster needed)

test-unit: ## Run Go unit and race tests
	@echo "==> Running Go unit tests and race detection..."
	go test -race -v ./...
	@echo "==> Running go vet..."
	go vet ./...

test-kyverno: ## Run offline Kyverno policy tests using Kyverno CLI
	@echo "==> Running Kyverno CLI policy tests..."
	kyverno test tests/kyverno

build: ## Build webhook and certgen binaries for current Linux container architecture
	@echo "==> Compiling static Go binaries (GOOS=linux GOARCH=$(GOARCH))..."
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=$(GOARCH) go build -trimpath -ldflags="-s -w" -o bin/webhook ./cmd/webhook
	@echo "==> Binaries built successfully in bin/"

docker-build: build ## Build webhook container image
	@echo "==> Building Docker image $(IMAGE_NAME)..."
	docker build -t $(IMAGE_NAME) .

cluster: ## Create kind cluster if it does not already exist
	@echo "==> Checking if kind cluster '$(CLUSTER_NAME)' exists..."
	@if kind get clusters | grep -q "^$(CLUSTER_NAME)$$"; then \
		echo "Kind cluster '$(CLUSTER_NAME)' is already running."; \
	else \
		echo "Creating kind cluster '$(CLUSTER_NAME)'..."; \
		kind create cluster --name $(CLUSTER_NAME) --config deploy/kind-cluster.yaml; \
	fi
	@kind get kubeconfig --name $(CLUSTER_NAME) > $(KUBECONFIG)

install-kyverno: cluster ## Install pinned Kyverno Helm chart
	@echo "==> Installing Kyverno (chart version $(KYVERNO_CHART_VERSION))..."
	helm repo add kyverno https://kyverno.github.io/kyverno/ 2>/dev/null || true
	helm repo update kyverno
	helm upgrade --install kyverno kyverno/kyverno \
		--namespace kyverno \
		--create-namespace \
		--version $(KYVERNO_CHART_VERSION) \
		-f deploy/kyverno/values.yaml
	@echo "==> Waiting for Kyverno admission controller deployment..."
	kubectl rollout status -n kyverno deployment/kyverno-admission-controller --timeout=300s

apply-policies: cluster ## Apply Kyverno cluster policies
	@echo "==> Applying Kyverno ClusterPolicies..."
	@applied=0; \
	for i in $$(seq 1 10); do \
		if kubectl apply -f policies/; then \
			applied=1; \
			break; \
		fi; \
		echo "Waiting for Kyverno webhook to accept policy mutations (attempt $$i/10)..."; \
		sleep 3; \
	done; \
	if [ "$$applied" -eq 0 ]; then \
		echo "Failed to apply Kyverno policies after 10 attempts"; \
		exit 1; \
	fi
	@echo "==> Kyverno ClusterPolicies applied:"
	kubectl get clusterpolicy
deploy-webhook: docker-build cluster ## Load image into kind and deploy mutating admission webhook
	@echo "==> Loading $(IMAGE_NAME) into kind cluster '$(CLUSTER_NAME)'..."
	kind load docker-image $(IMAGE_NAME) --name $(CLUSTER_NAME)
	@echo "==> Deploying webhook manifests and configuring TLS..."
	./scripts/deploy-webhook.sh

demo: prereqs-demo cluster install-kyverno apply-policies deploy-webhook ## Full end-to-end setup and e2e test execution
	@echo ""
	@echo "=========================================================="
	@echo "   Running End-to-End Admission Control Test Suite       "
	@echo "=========================================================="
	@echo ""
	./scripts/e2e.sh
	@echo ""
	@echo "[+] Demo completed successfully!"

clean: ## Delete kind cluster and remove generated artifacts
	@echo "==> Tearing down kind cluster '$(CLUSTER_NAME)'..."
	kind delete cluster --name $(CLUSTER_NAME) || true
	@echo "==> Cleaning local build and TLS artifacts..."
	rm -rf bin certs tls $(KUBECONFIG)
	@echo "[+] Clean complete."
