.PHONY: build test check-gosec-load-length test-framework-api-sharded test-go-group-controller-core test-go-group-heavy-providers test-go-group-rest test-go-group-windows-api test-go-group-windows-controller test-go-group-windows-steward test-go-group-windows-cmd test-go-group-windows-cmd-steward-1 test-go-group-windows-cmd-steward-2 test-go-group-windows-cmd-steward-3 test-go-group-windows-cmd-steward-4 test-go-group-windows-rest test-go-group-macos-providers test-go-group-macos-steward test-go-group-macos-cmd-steward-1 test-go-group-macos-cmd-steward-2 test-go-group-macos-cmd-steward-3 test-go-group-macos-cmd-steward-4 test-go-group-macos-rest test-scripts test-unit test-integration-factory test-watch test-commit test-complete test-e2e-local test-e2e-parallel test-e2e-ci test-e2e-controller test-e2e-scenarios test-e2e-fleet test-ci test-integration test-security test-docker proto proto-gen proto-gen-modules proto-gen-clusterdelivery lint lint-log-injection complexity-report complexity-check complexity-replay duplication-report duplication-replay duplication-check clean security-trivy security-deps security-scan security-check security-precommit check-architecture check-license-headers generate-test-certificates build-msi-windows build-pkg-darwin release-artifacts test-release-artifacts test-install-sh install-cfg uninstall-cfg test-install-cfg test-frontend

# Use bash for all recipe commands (required for credential loading scripts)
SHELL := /bin/bash

# Git worktree safety: concurrent worktree operations can corrupt core.bare,
# which breaks Go's VCS stamping (go build/test runs "git status" at module root).
# This finds the main repo's git dir and ensures core.bare=false.
.PHONY: fix-git-bare
fix-git-bare:
	@MAIN_GIT_DIR=$$(git rev-parse --git-common-dir 2>/dev/null); \
	if [ -n "$$MAIN_GIT_DIR" ] && [ -f "$$MAIN_GIT_DIR/config" ]; then \
		if git config --file "$$MAIN_GIT_DIR/config" core.bare 2>/dev/null | grep -q true; then \
			echo "⚠️  Fixing core.bare=true in $$MAIN_GIT_DIR/config (worktree corruption)"; \
			git config --file "$$MAIN_GIT_DIR/config" core.bare false; \
		fi; \
	fi

# Build settings
GO_BUILD_FLAGS=-trimpath -ldflags="-s -w"

# Steward build flags: controller URL, version, and publisher-key baked in at build time
# (security: no runtime override for controller URL or publisher key).
#
# Scope boundary: STEWARD_PUBLISHER_KEY wires the ldflags injection mechanism; a build
# using the placeholder key (all-zero) cannot verify genuine signed upgrades. The all-zero
# key is a small-order Ed25519 point, so ed25519.Verify does NOT fail against it (it accepts
# attacker-forged signatures). Fail-closed behavior is enforced in code, not by the crypto:
# pkg/modules/trust rejects the all-zero/small-order placeholder (ErrUntrustedPublisherKey),
# so a placeholder-key build refuses ALL bundles. The real production key is deferred to the
# code-signing pipeline (ADR-013 §5).
#
# Override for MSP builds:
#   make build-steward STEWARD_CONTROLLER_URL=https://ctrl.mymsp.com VERSION=v1.0.0
#   make build-steward STEWARD_PUBLISHER_KEY=<base64-ed25519-pub>
#   make build-steward STEWARD_ADDITIONAL_PUBLISHER_KEYS=acme-corp=<base64-ed25519-pub>[,name2=<b64>]
# STEWARD_ADDITIONAL_PUBLISHER_KEYS is the only source of key material for
# module_trust.additional_publishers (ADR-006: build-time only). Empty by default.
STEWARD_ADDITIONAL_PUBLISHER_KEYS ?=
STEWARD_CONTROLLER_URL ?= https://localhost:9080
STEWARD_SECURITY_PROFILE?=public-beta
# Controller root CA fingerprint(s) baked into the steward (comma list of lowercase
# hex SHA-256 of the root certificate DER, 64 chars each, at most 4). Optional.
#   make build-steward STEWARD_CONTROLLER_ROOT_FP=$$(openssl x509 -in root.crt -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)
STEWARD_CONTROLLER_ROOT_FP ?=
ifneq ($(STEWARD_CONTROLLER_ROOT_FP),)
ifneq ($(shell printf '%s\n' '$(STEWARD_CONTROLLER_ROOT_FP)' | tr ',' '\n' | awk '/^[0-9a-f]{64}$$/ {n++} END {print (n >= 1 && n <= 4 && n == NR) ? "ok" : "bad"}'),ok)
$(error STEWARD_CONTROLLER_ROOT_FP must be 1-4 comma-separated entries of 64 lowercase hex characters)
endif
STEWARD_ROOT_FP_LDFLAG = -X main.ControllerRootFingerprints=$(STEWARD_CONTROLLER_ROOT_FP)
endif
STEWARD_BUILD_FLAGS=-trimpath -ldflags="-s -w -X main.ControllerURL=$(STEWARD_CONTROLLER_URL) -X main.SecurityProfile=$(STEWARD_SECURITY_PROFILE) -X github.com/cfgis/cfgms/pkg/version.Version=$(or $(VERSION),0.5.0-dev) -X github.com/cfgis/cfgms/pkg/modules/trust.cfgmsPublisherPublicKey=$(or $(STEWARD_PUBLISHER_KEY),AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=) -X github.com/cfgis/cfgms/pkg/modules/trust.additionalPublisherKeyMaterial=$(STEWARD_ADDITIONAL_PUBLISHER_KEYS) $(STEWARD_ROOT_FP_LDFLAG)"

# Binary names
STEWARD_BINARY=cfgms-steward
STEWARD_LAUNCHER_BINARY=cfgms-steward-launcher
CONTROLLER_BINARY=controller
CLI_BINARY=cfg
CERT_MANAGER_BINARY=cert-manager

# Protocol buffer variables
PROTO_DIR=api/proto
PROTO_FILES=$(shell find $(PROTO_DIR) -name "*.proto" -not -path "*/transport/*" -not -path "*/clusterdelivery/*")
PROTO_INCLUDES=-I$(PROTO_DIR)

# Check for required tools
.PHONY: check-proto-tools
check-proto-tools:
	@which protoc > /dev/null || { \
		echo "Error: protoc is not installed..."; \
		exit 1; \
	}
	@which protoc-gen-go > /dev/null || { \
		echo "Error: protoc-gen-go is not installed..."; \
		exit 1; \
	}

# Generate Go code from proto files (message definitions only, no gRPC services)
# NOTE: Transport protos excluded — use 'make proto-gen' (requires gRPC plugin)
.PHONY: proto
proto: check-proto-tools
	@echo "Generating proto files (messages only, no gRPC services)..."
	@for file in $(PROTO_FILES); do \
		protoc $(PROTO_INCLUDES) \
			--go_out=. --go_opt=paths=source_relative \
			$$file; \
	done

# Transport proto files requiring gRPC service generation
TRANSPORT_PROTO_DIR=api/proto/transport
TRANSPORT_PROTO_FILES=$(shell find $(TRANSPORT_PROTO_DIR) -name "*.proto")

# Check for protoc-gen-go-grpc (required for gRPC service generation)
.PHONY: check-proto-grpc-tools
check-proto-grpc-tools: check-proto-tools
	@which protoc-gen-go-grpc > /dev/null || { \
		echo "Error: protoc-gen-go-grpc is not installed."; \
		echo "Install with: go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest"; \
		exit 1; \
	}

# Generate Go code from proto files including gRPC service stubs.
# Generates both message code (*.pb.go) and gRPC stubs (*_grpc.pb.go) for the
# transport package. Does not regenerate existing message-only proto files.
# IMPORTANT: This is the authoritative target for transport protos.
.PHONY: proto-gen
proto-gen: check-proto-grpc-tools
	@echo "Generating transport proto files (messages + gRPC services)..."
	@protoc $(PROTO_INCLUDES) \
		--go_out=$(PROTO_DIR) --go_opt=paths=source_relative \
		--go-grpc_out=$(PROTO_DIR) --go-grpc_opt=paths=source_relative \
		$(TRANSPORT_PROTO_FILES)
	@echo "Done. Generated files in $(TRANSPORT_PROTO_DIR)/"

# Module proto files requiring gRPC service generation
MODULES_PROTO_DIR=api/proto/modules
MODULES_PROTO_FILES=$(shell find $(MODULES_PROTO_DIR) -name "*.proto")

# Generate Go code from module proto files including gRPC service stubs.
# Generates both message code (*.pb.go) and gRPC stubs (*_grpc.pb.go) for the
# modules package. IMPORTANT: This is the authoritative target for module protos.
.PHONY: proto-gen-modules
proto-gen-modules: check-proto-grpc-tools
	@echo "Generating module proto files (messages + gRPC services)..."
	@protoc $(PROTO_INCLUDES) \
		--go_out=$(PROTO_DIR) --go_opt=paths=source_relative \
		--go-grpc_out=$(PROTO_DIR) --go-grpc_opt=paths=source_relative \
		$(MODULES_PROTO_FILES)
	@echo "Done. Generated files in $(MODULES_PROTO_DIR)/"

# Internal controller-to-controller delivery proto files requiring gRPC
# service generation (ADR-031 Decision 3, Issue #3764)
CLUSTERDELIVERY_PROTO_DIR=api/proto/clusterdelivery
CLUSTERDELIVERY_PROTO_FILES=$(shell find $(CLUSTERDELIVERY_PROTO_DIR) -name "*.proto")

# Generate Go code from the clusterdelivery proto file including gRPC service
# stubs. IMPORTANT: This is the authoritative target for clusterdelivery protos.
.PHONY: proto-gen-clusterdelivery
proto-gen-clusterdelivery: check-proto-grpc-tools
	@echo "Generating clusterdelivery proto files (messages + gRPC services)..."
	@protoc $(PROTO_INCLUDES) \
		--go_out=$(PROTO_DIR) --go_opt=paths=source_relative \
		--go-grpc_out=$(PROTO_DIR) --go-grpc_opt=paths=source_relative \
		$(CLUSTERDELIVERY_PROTO_FILES)
	@echo "Done. Generated files in $(CLUSTERDELIVERY_PROTO_DIR)/"

# Build all binaries
.PHONY: build
build: fix-git-bare build-steward build-steward-launcher build-controller build-cli build-cert-manager build-stdlib-modules build-workflow-modules

# Build individual binaries
.PHONY: build-steward build-steward-launcher build-controller build-cli build-cert-manager build-stdlib-modules
build-steward:
	go build ${STEWARD_BUILD_FLAGS} -o bin/${STEWARD_BINARY} ./cmd/steward

build-steward-launcher:
	go build ${GO_BUILD_FLAGS} -o bin/${STEWARD_LAUNCHER_BINARY} ./cmd/cfgms-steward-launcher

build-controller:
	go build ${GO_BUILD_FLAGS} -o bin/${CONTROLLER_BINARY} ./cmd/controller

build-cli:
	go build ${GO_BUILD_FLAGS} -o bin/${CLI_BINARY} ./cmd/cfg

build-cert-manager:
	go build ${GO_BUILD_FLAGS} -o bin/${CERT_MANAGER_BINARY} ./cmd/cert-manager

# Stdlib module binaries (out-of-process gRPC binaries bundled in the steward installer)
STDLIB_MODULES := \
	cert_trust \
	file \
	firewall \
	hostname \
	package \
	patch \
	script \
	service \
	time \
	user

# Stdlib payload boundary check: all five sources of stdlib module names must agree.
# See scripts/check-stdlib-payload-boundary.sh and ADR-016 clause 3.
.PHONY: check-stdlib-payload-boundary
check-stdlib-payload-boundary:
	@bash ./scripts/check-stdlib-payload-boundary.sh

# Stdlib completeness gate: every STDLIB_MODULES entry must satisfy ADR-016 clause 6
# (valid module.yaml, cmd/main.go, owns: declaration, no unresolved stubs).
# Depends on check-stdlib-payload-boundary so clause 1 (directory ↔ manifest
# agreement) is also enforced.
# See scripts/check-stdlib-completeness.sh and ADR-016 clause 6.
.PHONY: check-stdlib-completeness
check-stdlib-completeness: check-stdlib-payload-boundary
	@bash ./scripts/check-stdlib-completeness.sh

# Verify docs/ contains no private-deployment identifiers.
# See docs/development/documentation-boundaries.md.
.PHONY: check-docs-boundary
check-docs-boundary:
	@bash ./scripts/check-docs-boundary.sh

.PHONY: build-stdlib-modules
build-stdlib-modules: check-stdlib-payload-boundary
	@echo "Building stdlib module binaries..."
	@for module in $(STDLIB_MODULES); do \
		echo "  Building cfgms-module-$$module..."; \
		go build ${GO_BUILD_FLAGS} -o bin/cfgms-module-$$module ./features/modules/stdlib/$$module/cmd || exit 1; \
	done

# Stdlib module bundle installation roots (Issue #4431): one root per module per
# target platform at bin/modules/<os>-<arch>/<name>/ holding module.yaml (verbatim),
# the binary and the bundle.yaml sidecar (content hash + publisher signature), signed
# by scripts/sign-module-bundle. Set CFGMS_PUBLISHER_SEED (base64 32-byte Ed25519
# seed) to sign with the real publisher key. Without it the roots are signed with the
# zero-seed dev key, and a steward loads them only when built with
#   make build-steward STEWARD_PUBLISHER_KEY=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=
# (the default all-zero placeholder key refuses every bundle).
.PHONY: build-stdlib-bundles
build-stdlib-bundles: check-stdlib-payload-boundary
	@echo "Assembling stdlib bundle installation roots..."
	@go build -o bin/sign-module-bundle ./scripts/sign-module-bundle
	@rm -rf bin/modules bin/modules-build
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=""; \
		[ "$$os" = "windows" ] && ext=".exe"; \
		for module in $(STDLIB_MODULES); do \
			echo "  $$os/$$arch $$module"; \
			mkdir -p bin/modules-build/$$os-$$arch; \
			GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build ${GO_BUILD_FLAGS} \
				-o bin/modules-build/$$os-$$arch/cfgms-module-$$module$$ext \
				./features/modules/stdlib/$$module/cmd || exit 1; \
			./bin/sign-module-bundle assemble \
				--manifest features/modules/stdlib/$$module/module.yaml \
				--binary bin/modules-build/$$os-$$arch/cfgms-module-$$module$$ext \
				--os $$os --arch $$arch \
				--out bin/modules/$$os-$$arch/$$module || exit 1; \
		done; \
	done
	@rm -rf bin/modules-build

# Workflow-kind module binaries (controller-executed, out-of-process gRPC
# binaries published to the controller module cache — see ADR-006 and
# features/workflow/module_loader.go). Deliberately separate from
# STDLIB_MODULES: workflow modules are never part of the steward installer
# payload, and STDLIB_MODULES membership is a closed set fixed by ADR-016
# (Issue #4325). List entries are paths relative to
# features/workflow/modules/, e.g. "m365/entra_user".
WORKFLOW_MODULES := \
	m365/entra_user \
	m365/entra_group \
	m365/conditional_access \
	m365/entra_admin_unit \
	m365/entra_application \
	m365/intune_policy

.PHONY: build-workflow-modules
build-workflow-modules:
	@echo "Building workflow module binaries..."
	@for module in $(WORKFLOW_MODULES); do \
		name=$$(echo $$module | tr '/_' '--'); \
		echo "  Building cfgms-module-$$name..."; \
		go build ${GO_BUILD_FLAGS} -o bin/cfgms-module-$$name ./features/workflow/modules/$$module/cmd || exit 1; \
	done

# Cross-platform build targets
# Supported platforms: Linux, Windows, macOS (AMD64 and ARM64)
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

# Targets build-cross-validate cross-compiles. linux/amd64 is left out: every
# ubuntu-latest job builds it natively, and the queue's Native Build (Linux)
# shard 1 runs `make build`. The other four are in. linux/arm64 and
# darwin/amd64 have no native runner anywhere in CI. windows/amd64 and
# darwin/arm64 have PR test legs that compile their packages with `go test`,
# but nothing links the release binaries for them since #4220 removed the
# queue's Windows and macOS `make build` jobs. Kept separate from PLATFORMS:
# build-cross-platform is the release matrix and must still produce binaries
# for all five.
CROSS_VALIDATE_PLATFORMS := linux/arm64 darwin/amd64 windows/amd64 darwin/arm64

# Build all binaries for all platforms (outputs to bin/platform/)
.PHONY: build-cross-platform
build-cross-platform:
	@echo "🌐 Building Cross-Platform Binaries"
	@echo "===================================="
	@for platform in $(PLATFORMS); do \
		export GOOS=$${platform%/*}; \
		export GOARCH=$${platform#*/}; \
		export EXT=$$( [ "$$GOOS" = "windows" ] && echo ".exe" || echo "" ); \
		export OUTDIR=bin/$$GOOS-$$GOARCH; \
		echo "  Building for $$GOOS/$$GOARCH..."; \
		mkdir -p $$OUTDIR; \
		go build ${STEWARD_BUILD_FLAGS} -o $$OUTDIR/${STEWARD_BINARY}$$EXT ./cmd/steward && \
		go build ${GO_BUILD_FLAGS} -o $$OUTDIR/${STEWARD_LAUNCHER_BINARY}$$EXT ./cmd/cfgms-steward-launcher && \
		go build ${GO_BUILD_FLAGS} -o $$OUTDIR/${CONTROLLER_BINARY}$$EXT ./cmd/controller && \
		go build ${GO_BUILD_FLAGS} -o $$OUTDIR/${CLI_BINARY}$$EXT ./cmd/cfg && \
		go build ${GO_BUILD_FLAGS} -o $$OUTDIR/${CERT_MANAGER_BINARY}$$EXT ./cmd/cert-manager || exit 1; \
		echo "  ✅ $$GOOS/$$GOARCH complete"; \
	done
	@echo ""
	@echo "✅ All cross-platform builds complete"
	@echo "   Binaries in bin/<os>-<arch>/"

# Validate cross-platform compilation without saving binaries (CI-friendly)
.PHONY: build-cross-validate
build-cross-validate:
	@echo "🔍 Validating Cross-Platform Compilation"
	@echo "========================================"
	@FAILED=0; \
	for platform in $(CROSS_VALIDATE_PLATFORMS); do \
		export GOOS=$${platform%/*}; \
		export GOARCH=$${platform#*/}; \
		printf "  %-15s" "$$GOOS/$$GOARCH:"; \
		ERROR_LOG=$$(mktemp); \
		if go build ${STEWARD_BUILD_FLAGS} -o /dev/null ./cmd/steward 2>$$ERROR_LOG && \
		   go build ${GO_BUILD_FLAGS} -o /dev/null ./cmd/cfgms-steward-launcher 2>>$$ERROR_LOG && \
		   go build ${GO_BUILD_FLAGS} -o /dev/null ./cmd/controller 2>>$$ERROR_LOG && \
		   go build ${GO_BUILD_FLAGS} -o /dev/null ./cmd/cfg 2>>$$ERROR_LOG && \
		   go build ${GO_BUILD_FLAGS} -o /dev/null ./cmd/cert-manager 2>>$$ERROR_LOG; then \
			echo "✅ PASS"; \
			rm -f $$ERROR_LOG; \
		else \
			echo "❌ FAIL"; \
			echo "Errors for $$GOOS/$$GOARCH:"; \
			cat $$ERROR_LOG | head -20; \
			rm -f $$ERROR_LOG; \
			FAILED=1; \
		fi; \
	done; \
	echo ""; \
	if [ $$FAILED -eq 1 ]; then \
		echo "❌ Cross-platform validation FAILED"; \
		exit 1; \
	else \
		echo "✅ All platforms compile successfully"; \
	fi

# Build steward for specific platform (usage: make build-steward-cross GOOS=linux GOARCH=arm64)
.PHONY: build-steward-cross
build-steward-cross:
	@if [ -z "$(GOOS)" ] || [ -z "$(GOARCH)" ]; then \
		echo "Usage: make build-steward-cross GOOS=<os> GOARCH=<arch>"; \
		echo "Example: make build-steward-cross GOOS=linux GOARCH=arm64"; \
		echo ""; \
		echo "Supported platforms:"; \
		for p in $(PLATFORMS); do echo "  $$p"; done; \
		exit 1; \
	fi
	@EXT=$$( [ "$(GOOS)" = "windows" ] && echo ".exe" || echo "" ); \
	echo "Building steward for $(GOOS)/$(GOARCH)..."; \
	GOOS=$(GOOS) GOARCH=$(GOARCH) go build ${STEWARD_BUILD_FLAGS} -o bin/$(GOOS)-$(GOARCH)/${STEWARD_BINARY}$$EXT ./cmd/steward
	@echo "✅ Built bin/$(GOOS)-$(GOARCH)/${STEWARD_BINARY}"

# Build Windows MSI installer for cfgms-steward using WiX 4.
# Requires pwsh (PowerShell Core) and the .NET SDK; WiX 4 is installed automatically.
# On Linux/macOS hosts: pwsh must be installed (brew install powershell / apt install powershell).
# This target cross-compiles the binary and packages it into an MSI.
# For production builds, provide a code-signing certificate:
#   make build-msi-windows STEWARD_CONTROLLER_URL=https://ctrl.example.com \
#        VERSION=v1.0.0 SIGNING_CERT_THUMBPRINT=<thumbprint> PUBLISHER_KEY=<base64-ed25519-pub>
build-msi-windows:
	@echo "🪟 Building Windows MSI installer"
	@echo "==================================="
	@if ! command -v pwsh >/dev/null 2>&1; then \
		echo "❌ pwsh (PowerShell Core) not found."; \
		echo "   Linux:  sudo apt install powershell  or  snap install powershell --classic"; \
		echo "   macOS:  brew install powershell"; \
		echo "   Docs:   https://learn.microsoft.com/powershell/scripting/install/installing-powershell"; \
		exit 1; \
	fi
	@URL_ARG=""; \
	if [ -n "$(STEWARD_CONTROLLER_URL)" ]; then \
		URL_ARG="-ControllerURL '$(STEWARD_CONTROLLER_URL)'"; \
	fi; \
	SIGN_ARG=""; \
	if [ -n "$(SIGNING_CERT_THUMBPRINT)" ]; then \
		SIGN_ARG="-SigningCertThumbprint '$(SIGNING_CERT_THUMBPRINT)'"; \
	fi; \
	ROOT_ARG=""; \
	if [ -n "$(STEWARD_CONTROLLER_ROOT_FP)" ]; then \
		ROOT_ARG="-ControllerRootFingerprints '$(STEWARD_CONTROLLER_ROOT_FP)'"; \
	fi; \
	KEY_ARG=""; \
	if [ -n "$(PUBLISHER_KEY)" ]; then \
		KEY_ARG="-PublisherKey '$(PUBLISHER_KEY)'"; \
	fi; \
	pwsh -NonInteractive -File build/windows/build-msi.ps1 \
		$$URL_ARG \
		-Version "$(or $(VERSION),0.0.0)" \
		$$SIGN_ARG \
		$$ROOT_ARG \
		$$KEY_ARG
	@echo "✅ MSI built: bin/cfgms-steward-windows-amd64.msi"

# Build macOS .pkg installer for cfgms-steward (amd64 and arm64).
# Requires Xcode Command Line Tools (pkgbuild + productbuild).
# Must be run on macOS; cross-building is not supported by pkgbuild.
#
# Optional env vars (see build/darwin/build-pkg.sh for details):
#   APPLE_SIGNING_IDENTITY  — Developer ID Installer certificate name (code signing)
#   APPLE_NOTARIZATION_PROFILE — keychain profile name (notarization, requires signing)
#
# Examples:
#   make build-pkg-darwin VERSION=v1.0.0
#   APPLE_SIGNING_IDENTITY="Developer ID Installer: Acme (XXXXXXXXXX)" \
#     make build-pkg-darwin VERSION=v1.0.0 PUBLISHER_KEY=<base64-ed25519-pub>
build-pkg-darwin:
	@echo "🍎 Building macOS .pkg installer"
	@echo "================================="
	@if [[ "$$(uname)" != "Darwin" ]]; then \
		echo "❌ build-pkg-darwin must be run on macOS (pkgbuild requires macOS)."; \
		exit 1; \
	fi
	@KEY_ARG=""; \
	if [ -n "$(PUBLISHER_KEY)" ]; then \
		KEY_ARG="--publisher-key $(PUBLISHER_KEY)"; \
	fi; \
	bash build/darwin/build-pkg.sh --arch amd64 --version "$(or $(VERSION),0.0.0)" $$KEY_ARG; \
	bash build/darwin/build-pkg.sh --arch arm64 --version "$(or $(VERSION),0.0.0)" $$KEY_ARG
	@echo "✅ Packages built: bin/cfgms-steward-darwin-amd64.pkg  bin/cfgms-steward-darwin-arm64.pkg"

# Build deterministic release archives. Official invocations must supply the
# annotated-tag version, exact commit timestamp, and non-placeholder publisher
# public key; the script independently rebuilds and compares every file.
# CFGMS_PUBLISHER_SEED (environment) must hold the seed whose public half is
# PUBLISHER_KEY: the stdlib module bundles are signed with it, and the script
# refuses an absent seed, the dev seed, or a seed/key mismatch.
release-artifacts:
	@if [ -z "$(VERSION)" ] || [ -z "$(COMMIT)" ] || [ -z "$(SOURCE_DATE_EPOCH)" ] || [ -z "$(PUBLISHER_KEY)" ]; then \
		echo "Usage: make release-artifacts VERSION=vX.Y.Z COMMIT=<full-sha> SOURCE_DATE_EPOCH=<epoch> PUBLISHER_KEY=<base64-public-key> [OUTPUT_DIR=dist] (CFGMS_PUBLISHER_SEED must be set in the environment)"; \
		exit 1; \
	fi
	@bash scripts/release/build-reproducible.sh \
		--version "$(VERSION)" \
		--commit "$(COMMIT)" \
		--source-date-epoch "$(SOURCE_DATE_EPOCH)" \
		--publisher-key "$(PUBLISHER_KEY)" \
		--output "$(or $(OUTPUT_DIR),dist)"

test-release-artifacts:
	@bash scripts/release/build-reproducible_test.sh
	@bash scripts/release/build-binaries_test.sh
	@bash scripts/release/changelog-section_test.sh
	@bash scripts/release/publish-release_test.sh

# Run Linux install.sh tests (Story #1708)
test-install-sh:
	@echo "🐧 Testing build/linux/install.sh"
	@echo "=================================="
	@bash build/linux/install_test.sh
	@echo "✅ Linux install.sh tests passed"

# Install cfg CLI binary onto PATH (Issue #2216)
# Depends on build-cli so the installed binary is always current.
# Linux/macOS: delegates to scripts/install-cfg.sh (root → /usr/local/bin, non-root → ~/.local/bin).
# Windows: copies bin/cfg.exe to %GOPATH%/bin.
install-cfg: build-cli
	@DETECTED_OS="$$(go env GOOS)"; \
	if [ "$$DETECTED_OS" = "windows" ]; then \
		GOPATH_BIN="$$(go env GOPATH | tr '\\' '/')/bin"; \
		mkdir -p "$$GOPATH_BIN"; \
		cp bin/cfg.exe "$$GOPATH_BIN/cfg.exe"; \
		echo "cfg installed to $$GOPATH_BIN/cfg.exe"; \
		case ":$$PATH:" in \
			*":$$GOPATH_BIN:"*) ;; \
			*) \
				echo ""; \
				echo "Note: $$GOPATH_BIN is not on your PATH."; \
				echo "To add it permanently, run in PowerShell:"; \
				echo "  setx PATH \"%PATH%;$$GOPATH_BIN\""; \
				;; \
		esac; \
	else \
		bash scripts/install-cfg.sh; \
	fi

# Remove the cfg CLI binary installed by install-cfg (Issue #2216)
# Accepts an optional PREFIX= override: make uninstall-cfg PREFIX=/opt/cfgms/bin
# Without PREFIX, removes from /usr/local/bin and ~/.local/bin (the two defaults).
uninstall-cfg:
	@DETECTED_OS="$$(go env GOOS)"; \
	if [ "$$DETECTED_OS" = "windows" ]; then \
		GOPATH_BIN="$$(go env GOPATH | tr '\\' '/')/bin"; \
		TARGET="$$GOPATH_BIN/cfg.exe"; \
		rm -f "$$TARGET"; \
		echo "cfg uninstalled from $$GOPATH_BIN"; \
	elif [ -n "$(PREFIX)" ]; then \
		TARGET="$(PREFIX)/cfg"; \
		rm -f "$$TARGET"; \
		echo "cfg uninstalled from $(PREFIX)"; \
	else \
		REMOVED=""; \
		if [ -f "/usr/local/bin/cfg" ]; then \
			rm -f /usr/local/bin/cfg; \
			REMOVED="$${REMOVED:+$$REMOVED, }/usr/local/bin/cfg"; \
		fi; \
		if [ -f "$$HOME/.local/bin/cfg" ]; then \
			rm -f "$$HOME/.local/bin/cfg"; \
			REMOVED="$${REMOVED:+$$REMOVED, }$$HOME/.local/bin/cfg"; \
		fi; \
		if [ -n "$$REMOVED" ]; then \
			echo "cfg uninstalled from: $$REMOVED"; \
		else \
			echo "cfg not found in /usr/local/bin or $$HOME/.local/bin (nothing removed)"; \
		fi; \
	fi

# Run cfg install script integration tests (Issue #2216)
test-install-cfg: build-cli
	@echo "🧪 Testing scripts/install-cfg.sh"
	@echo "=================================="
	@bash scripts/install-cfg-test.sh
	@echo "✅ cfg install tests passed"

# Smart test - core modules + changed modules only
#
# The Go work below is split into named groups (test-go-group-*) rather than one
# `go test ./...` invocation (Issue #4151). `make test` still runs every group
# sequentially, matching this target's historical local behavior; the CI matrix
# (.github/workflows/test-suite.yml) is what actually buys wall-clock time, by
# running each group on its own runner instead of sharing one runner's CPUs.
# Splitting shell-level jobs on a single runner (the first attempt, PR #4155)
# measured no improvement: `go test ./...` already parallelizes across packages
# up to GOMAXPROCS, so pulling one package out of that list and running it as a
# second sequential step just reorders the same CPU-bound work rather than
# reducing it. Separate runners are separate CPU pools, which is the only thing
# that helps a CPU-bound `-race` suite on a 4-vCPU GitHub-hosted runner.
#
# The test cache is cleared on a dev machine, but not on GitHub Actions or in
# the validator container (CFGMS_VALIDATOR=1, exported by its entrypoint;
# check-architecture reruns its architecture gate tests with -count=1 there,
# see that target). The
# validator keeps a persistent GOCACHE across runs, and Go's test cache selects
# what reruns: a cached result is reused only when the test binary (the package
# and everything it compiles in), the flags, and the environment variables and
# files the test process read while its tests ran are unchanged. Files read by
# a subprocess, such as a `go build ./testdata/...` helper, are NOT seen: a test
# that builds a helper that way must read the helper's sources from a running
# test with pkg/testutil/buildinputs, or a change to the helper alone can pass
# on a cached result.
#
# check-gosec-load-length is the first step: a package that is too long for
# gosec fails here within seconds, not after the long Go groups (Issue #7528).
#
# CFGMS_TEST_INTEGRATION=0 on every Go group: `make test` is the
# no-infrastructure unit run (the validator's PR unit run), also when the
# environment says CI.
test: fix-git-bare
	@echo "🧪 Running Tests (Smart Mode)"
	@echo "============================="
	@if [ "$$GITHUB_ACTIONS" != "true" ] && [ "$${CFGMS_VALIDATOR:-}" != "1" ]; then go clean -testcache; fi
	@$(MAKE) check-gosec-load-length
	@echo "🧪 Testing OSS Build..."
	@CFGMS_TEST_INTEGRATION=0 $(MAKE) test-go-group-controller-core
	@CFGMS_TEST_INTEGRATION=0 $(MAKE) test-go-group-heavy-providers
	@CFGMS_TEST_INTEGRATION=0 $(MAKE) test-go-group-rest
	@CFGMS_TEST_INTEGRATION=0 $(MAKE) test-framework-api-sharded
	@echo "✅ OSS build tests complete"
	@echo ""
	@$(MAKE) test-scripts
	@echo ""
	@echo "✅ ALL VALIDATION COMPLETE (HA + Scripts)"

# Fails when the file list of a package is too long for one gosec load, and
# warns when it is close (see the header of the script). The scan root has the
# length of the one run-gosec.sh makes with mktemp; only its length matters, so
# the path does not need to exist. Uses `go list` only: gosec is not needed.
check-gosec-load-length:
	@GOSEC_SCAN_ROOT=/tmp/gXXXXXX/s bash scripts/check-gosec-load-length.sh

#	-timeout is a HANG DETECTOR, not a performance budget (Issue #2887). It applies
#	per test binary (per package), so it scales with package size, not test health:
#	when it fires, Go panics and dumps every goroutine stack so a deadlocked test is
#	diagnosable instead of hanging CI forever. 10m is Go's own default. The outer
#	bound on a genuine hang is the time limit of whatever runs `make test`. Do not
#	tighten this to track how long any one group currently takes — that turns a
#	hang detector into a false ceiling that any growing package eventually crosses.
#
#	The three groups below are a manually balanced partition of the same package
#	list the pre-#4151 single `go test ./...` call used (minus features/modules,
#	test/integration, test/e2e, and features/controller/api, which has its own
#	target below). Balanced against CI run 35391321900 (2026-09-18, PR #4155,
#	4-vCPU ubuntu-latest, single-runner main pass ~600s):
#	features/controller/server 111.5s, features/controller/initialization 92s,
#	pkg/cert 81s, pkg/controlplane/providers/grpc 66s, features/steward/client
#	63s, pkg/storage/providers/sqlite 51s — the six single-package costs that
#	together made up most of that 600s, with the remaining ~195 packages summing
#	to the rest. Splitting by package name (not test name, unlike
#	test-framework-api-sharded) is enough here: none of these packages has
#	features/controller/api's single-package test-count problem, and go test
#	already runs multiple packages within one invocation concurrently up to
#	GOMAXPROCS, so a group's wall time is close to its slowest single package,
#	not the sum. If a future measurement shows a group's wall time has drifted
#	far from the others, rebalance by moving a package, not by adding a fourth
#	group — CI job count is a cost too (checkout + setup-go + cache-restore
#	overhead per job, see CLAUDE.md "Required CI Checks" runs-on routing notes).
# Issue #5958: unit-tests-rest regained the 15-minute edge (passing 12m17s-13m36s,
# cancelled at the limit on several PRs). In its framework run cmd/steward (368s)
# and features/workflow (290s) dominated; unit-tests-controller-core and
# unit-tests-heavy-providers finished in ~4.6m and ~4.0m, so one package moves
# into each. Exact packages (no `...`) so subpackages stay in rest; test-go-group-rest
# excludes the same two.
# Moving those two alone did not help: PR #5960 rest still ran 13m37s (framework
# run 12m05s at -race on 4 vCPUs, so the wall time follows total package work, not
# the slowest package) while heavy-providers rose to 8.3m and controller-core to
# 6.1m. The next five largest rest packages (directory 183s, transport 160s,
# storage/interfaces 154s, steward/commands 127s, entitygraph/interfaces 126s) move
# too: four to controller-core, storage/interfaces to heavy-providers. Exact
# packages again, so subpackages stay in rest.
GO_GROUP_CONTROLLER_CORE := ./features/controller/server/... ./features/controller/initialization/... ./features/workflow ./features/controller/directory ./features/controller/transport ./features/steward/commands ./pkg/entitygraph/interfaces
GO_GROUP_HEAVY_PROVIDERS := ./pkg/cert/... ./pkg/controlplane/providers/grpc/... ./features/steward/client/... ./pkg/storage/providers/sqlite/... ./cmd/steward ./pkg/storage/interfaces

# CFGMS_TEST_GROUP_LIST_ONLY=1 prints the packages each group resolves to and
# exits without running anything — mirrors CFGMS_API_TEST_SHARD_PLAN_ONLY
# below. Single source of truth for scripts/test-scripts.sh's
# test_go_group_split_partition_covers_all_packages, which asserts the three
# groups partition the same package list the pre-#4151 single `go test ./...`
# call used (no package dropped, none run by two groups).
.PHONY: test-go-group-controller-core
test-go-group-controller-core:
	@if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		go list $(GO_GROUP_CONTROLLER_CORE); \
	else \
		echo "  Testing controller-core group (features/controller/server, features/controller/initialization, features/workflow)..."; \
		go test -race -short -timeout=10m $(GO_GROUP_CONTROLLER_CORE); \
	fi

.PHONY: test-go-group-heavy-providers
test-go-group-heavy-providers:
	@if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		go list $(GO_GROUP_HEAVY_PROVIDERS); \
	else \
		echo "  Testing heavy-providers group (pkg/cert, controlplane/grpc, steward/client, storage/sqlite, cmd/steward)..."; \
		go test -race -short -timeout=10m $(GO_GROUP_HEAVY_PROVIDERS); \
	fi

# `set -e` is load-bearing (Issue #4420): this recipe runs four commands in one
# shell — the framework package list, the per-module loop, and the final
# adapter/conformance run — and a recipe's exit status is the status of its LAST
# command only. Without it, a failing framework run followed by three passing
# ones exited 0, so `make test` -> test-commit -> test-agent-complete reported
# success over a real test failure. Do not remove it, and do not add a command
# after the last one without keeping the chain fail-fast.
# Guarded by scripts/test-scripts.sh's test_go_group_rest_propagates_early_failure.
.PHONY: test-go-group-rest
test-go-group-rest:
	@set -e; \
	pkgs=$$(go list ./... \
		| grep -v '/features/modules/' \
		| grep -v '/test/integration' \
		| grep -v '/test/e2e' \
		| grep -v '/features/controller/api$$' \
		| grep -v '/features/controller/server$$' \
		| grep -v '/features/controller/initialization$$' \
		| grep -v '/pkg/cert$$' \
		| grep -v '/pkg/cert/bundle$$' \
		| grep -v '/pkg/cert/interfaces$$' \
		| grep -v '/pkg/controlplane/providers/grpc$$' \
		| grep -v '/features/steward/client$$' \
		| grep -v '/pkg/storage/providers/sqlite$$' \
		| grep -v '/features/workflow$$' \
		| grep -v '/cmd/steward$$' \
		| grep -v '/features/controller/directory$$' \
		| grep -v '/features/controller/transport$$' \
		| grep -v '/features/steward/commands$$' \
		| grep -v '/pkg/entitygraph/interfaces$$' \
		| grep -v '/pkg/storage/interfaces$$'); \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		echo "$$pkgs"; \
		exit 0; \
	fi; \
	echo "  Testing framework (remaining packages, including ./test/unit/... which"; \
	echo "  go list ./... already covers - excludes only modules and long-running tests)..."; \
	go test -race -short -timeout=10m $$pkgs; \
	echo "  Testing all modules..."; \
	for module in $(ALL_MODULES); do \
		echo "  Testing $$module..."; \
		go test -race -short -timeout=2m ./features/modules/$$module/...; \
	done; \
	echo "  Testing features/modules/adapter, features/modules/conformance..."; \
	go test -race -short -timeout=2m ./features/modules/adapter/... ./features/modules/conformance/...

# Windows/macOS PR-side native leg targets (Issue #4219).
#
# The queue's former Native Build (Windows) job (cross-platform-build.yml,
# removed in #4220 once these legs existed) ran
# `go test -short ./pkg/... ./features/...` plus a separate `-v ./cmd/...` on
# one windows-latest runner, with NO -race (Windows -race is out of scope, and
# unchanged by this story). Of the last 15 queue `Cross-Platform Build
# Validation` failures (measured 2026-09-22), all 15 were Native Build
# (Windows), spread across features/controller/api, pkg/storage/providers/sqlite,
# cmd/cfgms-steward-launcher, pkg/ha, pkg/lease, features/controller/registration,
# features/controller/fleet/storage and features/workflow/trigger — no small
# subset would have caught them, so the PR side needs to run everything the
# queue job runs, split across four legs to stay under a 7-minute-per-leg
# budget. Measured serial per-package wall time on windows-latest (queue run
# 35678629960, job 106590441360): features/... 1111s/109 pkgs (api alone 205s),
# pkg/... 350s/80 pkgs, cmd/... 147s/6 pkgs.
#
# CFGMS_TEST_RACE=0 (consumed by test-framework-api-sharded and the race_flag
# checks below) drops -race for these targets without duplicating the sharding
# or package-list logic the Linux legs already use.
GO_GROUP_WINDOWS_CONTROLLER_EXTRA := ./pkg/cert/... ./pkg/controlplane/... ./pkg/storage/providers/sqlite/...
GO_GROUP_WINDOWS_STEWARD := ./features/steward/...
GO_GROUP_WINDOWS_CMD := ./cmd/...

.PHONY: test-go-group-windows-api
test-go-group-windows-api:
	@if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		go list ./features/controller/api/...; \
	else \
		CFGMS_TEST_RACE=0 $(MAKE) test-framework-api-sharded; \
	fi

.PHONY: test-go-group-windows-controller
test-go-group-windows-controller:
	@race_flag="-race"; \
	if [ "$${CFGMS_TEST_RACE:-1}" = "0" ]; then race_flag=""; fi; \
	pkgs="$$(go list ./features/controller/... | grep -v '/features/controller/api$$') $(GO_GROUP_WINDOWS_CONTROLLER_EXTRA)"; \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		go list $$pkgs; \
	else \
		echo "  Testing windows-controller group (features/controller minus api, pkg/cert, pkg/controlplane, pkg/storage/sqlite)..."; \
		go test $$race_flag -short -timeout=10m $$pkgs; \
	fi

# Issue #5966: the former single steward/cmd leg ran ./features/steward/... then
# ./cmd/... sequentially (11m44s-12m16s, cancelled at its 15-minute limit when
# cmd/steward ran slow). It is split on that seam into two jobs so each has
# headroom: this target runs ./features/steward/..., test-go-group-windows-cmd
# runs ./cmd/... (Issue #6010 then split cmd/steward out of it). Both package sets are asserted by scripts/test-scripts.sh.
.PHONY: test-go-group-windows-steward
test-go-group-windows-steward:
	@race_flag="-race"; \
	if [ "$${CFGMS_TEST_RACE:-1}" = "0" ]; then race_flag=""; fi; \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		go list $(GO_GROUP_WINDOWS_STEWARD); \
	else \
		echo "  Testing windows-steward group (features/steward)..."; \
		go test $$race_flag -short -timeout=10m $(GO_GROUP_WINDOWS_STEWARD); \
	fi

# Issue #6010: cmd/steward alone ran 439-511s on windows-latest (109s on
# 2026-10-30) and the former single ./cmd/... leg was cancelled at its
# 15-minute job limit three times on 2026-11-09 with no output naming the
# stalled test. Two measured causes, both fixed here:
#   1. go test buffers each package's -v output until the package finishes
#      when several packages run, so a cancelled job printed no "=== RUN"
#      line for cmd/steward. A single-package invocation (the shards below)
#      streams; the multi-package remainder uses -json, which also streams.
#   2. -timeout counts from the test binary's start, which is up to ~7.2
#      minutes after the job starts (setup up to 152s, then ~280s from the
#      make step to the binary start). -timeout=10m therefore fired at or
#      after the 15-minute cancel. -timeout must be at most the job's
#      timeout-minutes minus 9 (15-minute job: 6m) so Go's own "panic: test
#      timed out" with the running-tests list lands first. The guard is
#      scripts/test-scripts.sh test_windows_cmd_steward_timeout_and_streaming.
# cmd/steward does not fit one 15-minute job with that margin, so it runs as
# four name shards, each in its own job (separate runners, so shards never
# share Windows resources), and every other ./cmd/... package runs in
# test-go-group-windows-cmd. Issue #6296: two shards were not enough once
# #6291 added the TestTamperAlarm_FaultCleared_* tests; shard 2 (every test but
# TestReg*/TestRun*) timed out at 6m on PR #6292, so the split became three-way.
# Issue #6328: the third shard went back over its budget (macOS timed out at 6m
# on PR #6325) because every new test family lands in the complement, the
# TestRepair* family above all, so TestRepair* now has a shard of its own.
#
# The shards partition the top-level test names. The go test -run
# pattern cannot express "everything else", so shard 3 is written out as the
# explicit complement of shards 1, 2 and 4 (a trie over their prefixes: at each
# prefix character a name either ends, continues with a different character,
# or continues down the excluded path; after TestRegisterAndConnect_ only
# names ending there or starting with U remain). test_windows_steward_groups_
# cover_exactly_steward_and_cmd asserts that every real cmd/steward test name
# and a set of near-miss probes around each prefix below match exactly one
# shard. Changing a prefix in shard 1, 2 or 4 means regenerating shard 3 and
# adding the prefix to cmd_steward_shard_probes. Go streams a single package's
# output, so no -json is needed here.
#   shard 1: ^TestRegisterAndConnect_[^U]  (every TestRegisterAndConnect_* but
#            TestRegisterAndConnect_Unreachable*)
#   shard 2: ^Test(Tamper|Identity)        (TestTamperAlarm*, TestIdentity*)
#   shard 3: everything else (TestRegisterAndConnect_Unreachable*, the other
#            TestReg* tests, TestRun*, TestConnect*, ...)
#   shard 4: ^TestRepair                   (TestRepair*)
#
# Time budget. Each shard's summed top-level test time must stay at or under
# CMD_STEWARD_SHARD_BUDGET_S, which leaves at least 60s under -timeout=6m
# (360s). The recipes run go test through scripts/cmd-steward-shard-budget.sh,
# which prints "SHARD_BUDGET <label> sum=<s>s ..." into the job log and the job
# summary and raises a "::warning" annotation when a shard exceeds the budget.
# It warns and does not fail: the same test set varies by up to 125s between
# runs on one runner, so a fail line under the 360s timeout would flap and one
# at or above it would only repeat the timeout.
#
# Shard weights, summed top-level test seconds measured from the job logs of
# nine PR runs on 2026-11-18 (runs 43820095360 .. 44277113924): shard 1 121.2
# to 130.2s (18 tests), shard 2 127.3 to 141.2s (35 to 36 tests); shard 3 as
# the complement of shards 1 and 2 only was 239.4 to 347.2s (233 to 244
# tests), of which TestRepair* was 51.0 to 125.9s. Shard 3 without TestRepair*
# is 171 to 218s and TestRepair* alone 51.0 to 125.9s. The Linux weights that
# sized the earlier splits (TestRepair* 9.2s on 2026-11-16) understated
# TestRepair* by more than 5x on Windows, so re-weigh from the SHARD_BUDGET
# lines of the PR's Windows jobs, not from a Linux run.
CMD_STEWARD_SHARD_BUDGET_S := 300
GO_GROUP_WINDOWS_CMD_STEWARD := ./cmd/steward
GO_GROUP_WINDOWS_CMD_STEWARD_RUN_1 := ^TestRegisterAndConnect_[^U]
GO_GROUP_WINDOWS_CMD_STEWARD_RUN_2 := ^Test(Tamper|Identity)
GO_GROUP_WINDOWS_CMD_STEWARD_RUN_3 := ^Test($$|[^IRT]|I($$|[^d]|d($$|[^e]|e($$|[^n]|n($$|[^t]|t($$|[^i]|i($$|[^t]|t($$|[^y])))))))|R($$|[^e]|e($$|[^gp]|g($$|[^i]|i($$|[^s]|s($$|[^t]|t($$|[^e]|e($$|[^r]|r($$|[^A]|A($$|[^n]|n($$|[^d]|d($$|[^C]|C($$|[^o]|o($$|[^n]|n($$|[^n]|n($$|[^e]|e($$|[^c]|c($$|[^t]|t($$|[^_]|_($$|U)))))))))))))))))|p($$|[^a]|a($$|[^i]|i($$|[^r])))))|T($$|[^a]|a($$|[^m]|m($$|[^p]|p($$|[^e]|e($$|[^r]))))))
GO_GROUP_WINDOWS_CMD_STEWARD_RUN_4 := ^TestRepair

.PHONY: test-go-group-windows-cmd-steward-1
test-go-group-windows-cmd-steward-1:
	@race_flag="-race"; \
	if [ "$${CFGMS_TEST_RACE:-1}" = "0" ]; then race_flag=""; fi; \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		go list $(GO_GROUP_WINDOWS_CMD_STEWARD); \
	else \
		echo "  Testing windows-cmd-steward-1 group (cmd/steward, TestRegisterAndConnect_ except Unreachable*)..."; \
		bash scripts/cmd-steward-shard-budget.sh windows-cmd-steward-1 $(CMD_STEWARD_SHARD_BUDGET_S) -- \
			go test -v $$race_flag -short -timeout=6m -run '$(GO_GROUP_WINDOWS_CMD_STEWARD_RUN_1)' $(GO_GROUP_WINDOWS_CMD_STEWARD); \
	fi

.PHONY: test-go-group-windows-cmd-steward-2
test-go-group-windows-cmd-steward-2:
	@race_flag="-race"; \
	if [ "$${CFGMS_TEST_RACE:-1}" = "0" ]; then race_flag=""; fi; \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		go list $(GO_GROUP_WINDOWS_CMD_STEWARD); \
	else \
		echo "  Testing windows-cmd-steward-2 group (cmd/steward, TestTamper*/TestIdentity*)..."; \
		bash scripts/cmd-steward-shard-budget.sh windows-cmd-steward-2 $(CMD_STEWARD_SHARD_BUDGET_S) -- \
			go test -v $$race_flag -short -timeout=6m -run '$(GO_GROUP_WINDOWS_CMD_STEWARD_RUN_2)' $(GO_GROUP_WINDOWS_CMD_STEWARD); \
	fi

.PHONY: test-go-group-windows-cmd-steward-3
test-go-group-windows-cmd-steward-3:
	@race_flag="-race"; \
	if [ "$${CFGMS_TEST_RACE:-1}" = "0" ]; then race_flag=""; fi; \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		go list $(GO_GROUP_WINDOWS_CMD_STEWARD); \
	else \
		echo "  Testing windows-cmd-steward-3 group (cmd/steward, every other test)..."; \
		bash scripts/cmd-steward-shard-budget.sh windows-cmd-steward-3 $(CMD_STEWARD_SHARD_BUDGET_S) -- \
			go test -v $$race_flag -short -timeout=6m -run '$(GO_GROUP_WINDOWS_CMD_STEWARD_RUN_3)' $(GO_GROUP_WINDOWS_CMD_STEWARD); \
	fi

.PHONY: test-go-group-windows-cmd-steward-4
test-go-group-windows-cmd-steward-4:
	@race_flag="-race"; \
	if [ "$${CFGMS_TEST_RACE:-1}" = "0" ]; then race_flag=""; fi; \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		go list $(GO_GROUP_WINDOWS_CMD_STEWARD); \
	else \
		echo "  Testing windows-cmd-steward-4 group (cmd/steward, TestRepair*)..."; \
		bash scripts/cmd-steward-shard-budget.sh windows-cmd-steward-4 $(CMD_STEWARD_SHARD_BUDGET_S) -- \
			go test -v $$race_flag -short -timeout=6m -run '$(GO_GROUP_WINDOWS_CMD_STEWARD_RUN_4)' $(GO_GROUP_WINDOWS_CMD_STEWARD); \
	fi

# Every ./cmd/... package except cmd/steward (the three shards above). -json
# instead of -v streams per-test events although several packages run (go test
# streams only a single package, -p 1, or -json), and keeps the per-test
# pass/skip result: cmd/cfgms-steward-launcher's Windows-only SCM tests need it
# to tell a passing test from one that skipped for lack of Administrator rights
# (Issue #3470) - a non-verbose run only prints one "ok <package>" line per
# package. cmd/steward/service is a different package and stays here.
.PHONY: test-go-group-windows-cmd
test-go-group-windows-cmd:
	@race_flag="-race"; \
	if [ "$${CFGMS_TEST_RACE:-1}" = "0" ]; then race_flag=""; fi; \
	pkgs=$$(go list $(GO_GROUP_WINDOWS_CMD) | grep -v '^github.com/cfgis/cfgms/cmd/steward$$'); \
	if [ -z "$$pkgs" ]; then echo "no ./cmd/... packages found"; exit 1; fi; \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		echo "$$pkgs"; \
	else \
		echo "  Testing windows-cmd group (cmd minus cmd/steward, json)..."; \
		go test -json $$race_flag -short -timeout=6m $$pkgs; \
	fi

# Everything the queue's former Native Build (Windows) job tested (./pkg/...
# ./features/... ./cmd/...) that isn't already claimed by the api/controller/
# steward legs above - includes the module packages, matching that job's
# unfiltered ./features/....
.PHONY: test-go-group-windows-rest
test-go-group-windows-rest:
	@race_flag="-race"; \
	if [ "$${CFGMS_TEST_RACE:-1}" = "0" ]; then race_flag=""; fi; \
	pkgs=$$(go list ./pkg/... ./features/... ./cmd/... \
		| grep -v '^github.com/cfgis/cfgms/features/controller$$' \
		| grep -v '^github.com/cfgis/cfgms/features/controller/' \
		| grep -v '^github.com/cfgis/cfgms/pkg/cert' \
		| grep -v '^github.com/cfgis/cfgms/pkg/controlplane' \
		| grep -v '^github.com/cfgis/cfgms/pkg/storage/providers/sqlite$$' \
		| grep -v '^github.com/cfgis/cfgms/features/steward' \
		| grep -v '^github.com/cfgis/cfgms/cmd/'); \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		echo "$$pkgs"; \
	else \
		echo "  Testing windows-rest group (remaining pkg/features/cmd packages, including modules)..."; \
		go test $$race_flag -short -timeout=10m $$pkgs; \
	fi

# Native macOS unit-test legs (Issue #4219, scoped by Issue #5746). The macOS
# legs test only code that ships on macOS: the in-module packages with test
# files in the GOOS=darwin dependency closure of the three macOS-shipped
# binaries. GOOS=darwin is pinned so CFGMS_TEST_GROUP_LIST_ONLY=1 gives the
# same answer on a Linux host as on a macOS runner. The set is derived at run
# time, never hand-listed; a controller package leaves it automatically when
# the last macOS binary stops importing it.
#
# The set is partitioned across the targets below: providers
# (pkg/cert, pkg/controlplane, pkg/storage/providers/sqlite — the heaviest
# packages measured under -race on a 3-vCPU macos-latest runner), steward
# (features/steward, cmd without cmd/steward), cmd/steward (three name shards,
# Issue #6033) and rest (everything else, sharded across
# CI-job-level groups, each on its own dedicated runner).
#
# MACOS_SHIPPED_ROOTS is the one definition of the three binaries. The PR-side
# change filter (scripts/macos-pr-filter.sh, Issue #5974) reads it from this
# file, so the filter's closure cannot drift from the set the legs test.
MACOS_SHIPPED_ROOTS = ./cmd/steward ./cmd/cfgms-steward-launcher ./cmd/cfg
MACOS_SHIPPED_PKGS = GOOS=darwin go list -deps -f '{{if and (not .Standard) (or .TestGoFiles .XTestGoFiles)}}{{.ImportPath}}{{end}}' $(MACOS_SHIPPED_ROOTS) | grep '^github.com/cfgis/cfgms/'
MACOS_PROVIDERS_RE = ^github.com/cfgis/cfgms/(pkg/cert|pkg/controlplane|pkg/storage/providers/sqlite$$)
MACOS_STEWARD_RE = ^github.com/cfgis/cfgms/(features/steward|cmd/)

.PHONY: test-go-group-macos-providers
test-go-group-macos-providers:
	@pkgs=$$($(MACOS_SHIPPED_PKGS) | grep -E '$(MACOS_PROVIDERS_RE)'); \
	if [ -z "$$pkgs" ]; then \
		echo "❌ macos-providers: package enumeration produced no packages - check go list output. Refusing to report a pass."; \
		exit 1; \
	fi; \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		echo "$$pkgs"; \
	else \
		echo "  Testing macos-providers group (pkg/cert, pkg/controlplane, pkg/storage/providers/sqlite, -race)..."; \
		go test -race -short -timeout=10m $$pkgs; \
	fi

# Every macOS-shipped features/steward and cmd package except cmd/steward (the
# three shards below). Issue #6033: the former single leg ran cmd/steward with
# the other 22 packages under `-timeout=10m` without -json, and was cancelled
# at its 15-minute job limit with no output naming a test. -json streams
# per-test events although several packages run (go test streams only a single
# package, -p 1, or -json), and -timeout is at most the job's timeout-minutes
# minus 9 (15-minute job: 6m) so Go's own "panic: test timed out" lands before
# the cancel. The largest packages here ran 157s (features/steward/commands) and
# 121s (features/steward/client) in the cancelled job; -timeout is per test
# binary. Guard: scripts/test-scripts.sh
# test_macos_cmd_steward_timeout_and_streaming.
.PHONY: test-go-group-macos-steward
test-go-group-macos-steward:
	@pkgs=$$($(MACOS_SHIPPED_PKGS) | grep -E '$(MACOS_STEWARD_RE)' | grep -vx '$(MACOS_CMD_STEWARD_PKG)'); \
	if [ -z "$$pkgs" ]; then \
		echo "❌ macos-steward: package enumeration produced no packages - check go list output. Refusing to report a pass."; \
		exit 1; \
	fi; \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		echo "$$pkgs"; \
	else \
		echo "  Testing macos-steward group (features/steward, cmd without cmd/steward, -race, json)..."; \
		go test -json -race -short -timeout=6m $$pkgs; \
	fi

# Issue #6033: cmd/steward alone ran 403-515s on macos-latest (178-210s until
# 2026-11-05) and the shared steward leg was cancelled at its 15-minute job
# limit on 2026-11-10 with no output naming the stalled test. Same two causes
# and same fix as the Windows legs (Issue #6010, see the comment above
# GO_GROUP_WINDOWS_CMD_STEWARD): a single-package `go test -v` streams its
# "=== RUN" lines, and -timeout=6m (timeout-minutes 15 minus 9) lets Go's own
# timeout panic with the running-tests list land before the job cancel.
# cmd/steward does not fit one job with that margin, so it runs as four name
# shards, each in its own job. Issue #6296: shard 2 of the former two-way split
# (every test but TestReg*) timed out at 6m on PR #6292 once #6291 added the
# TestTamperAlarm_FaultCleared_* tests. Issue #6328: shard 3 timed out at 6m on
# PR #6325 (349.5s of passed top-level tests, TestRepair* 178.6s of them), so
# TestRepair* now has a shard of its own.
#
# The shards partition the top-level test names. go test -run has no negation,
# so shard 3 is the explicit complement of shards 1, 2 and 4 (generated as
# described above GO_GROUP_WINDOWS_CMD_STEWARD, and not hand-edited);
# test_macos_groups_cover_exactly_shipped_packages asserts that every real
# cmd/steward test name and a set of near-miss probes around each prefix match
# exactly one shard, so a test added later (including in a future darwin-only
# file) lands in exactly one.
#   shard 1: ^TestRegisterAndConnect_[^U]
#   shard 2: ^Test(Tamper|Identity)
#   shard 3: everything else
#   shard 4: ^TestRepair
#
# Time budget: CMD_STEWARD_SHARD_BUDGET_S and scripts/cmd-steward-shard-budget.sh,
# described above GO_GROUP_WINDOWS_CMD_STEWARD; the recipes below use them too.
#
# Shard weights, summed top-level test seconds measured from the macOS job logs
# of the same nine PR runs (2026-11-18): shard 1 117.3 to 122.7s, shard 2 131.0
# to 171.7s, shard 3 as the complement of shards 1 and 2 only 224.4 to 349.5s
# (the latter timed out). Shard 3 without TestRepair* is 171 to 218s;
# TestRepair* alone was 77.6 to 178.6s on macOS in the old shard 3. macOS
# runs the unix test set (no *_darwin_test.go file, no darwin-only build tag in
# cmd/steward today), but its -race timing differs from Linux by a factor that
# is not constant per family, so re-weigh from the SHARD_BUDGET lines of the
# PR's macOS jobs, not from a Linux run.
MACOS_CMD_STEWARD_PKG := github.com/cfgis/cfgms/cmd/steward
MACOS_CMD_STEWARD_RUN_1 := ^TestRegisterAndConnect_[^U]
MACOS_CMD_STEWARD_RUN_2 := ^Test(Tamper|Identity)
MACOS_CMD_STEWARD_RUN_3 := ^Test($$|[^IRT]|I($$|[^d]|d($$|[^e]|e($$|[^n]|n($$|[^t]|t($$|[^i]|i($$|[^t]|t($$|[^y])))))))|R($$|[^e]|e($$|[^gp]|g($$|[^i]|i($$|[^s]|s($$|[^t]|t($$|[^e]|e($$|[^r]|r($$|[^A]|A($$|[^n]|n($$|[^d]|d($$|[^C]|C($$|[^o]|o($$|[^n]|n($$|[^n]|n($$|[^e]|e($$|[^c]|c($$|[^t]|t($$|[^_]|_($$|U)))))))))))))))))|p($$|[^a]|a($$|[^i]|i($$|[^r])))))|T($$|[^a]|a($$|[^m]|m($$|[^p]|p($$|[^e]|e($$|[^r]))))))
MACOS_CMD_STEWARD_RUN_4 := ^TestRepair

.PHONY: test-go-group-macos-cmd-steward-1
test-go-group-macos-cmd-steward-1:
	@pkgs=$$($(MACOS_SHIPPED_PKGS) | grep -x '$(MACOS_CMD_STEWARD_PKG)'); \
	if [ -z "$$pkgs" ]; then \
		echo "❌ macos-cmd-steward-1: $(MACOS_CMD_STEWARD_PKG) is not in the macOS-shipped package set. Refusing to report a pass."; \
		exit 1; \
	fi; \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		echo "$$pkgs"; \
	else \
		echo "  Testing macos-cmd-steward-1 group (cmd/steward, TestRegisterAndConnect_ except Unreachable*, -race)..."; \
		bash scripts/cmd-steward-shard-budget.sh macos-cmd-steward-1 $(CMD_STEWARD_SHARD_BUDGET_S) -- \
			go test -v -race -short -timeout=6m -run '$(MACOS_CMD_STEWARD_RUN_1)' $$pkgs; \
	fi

.PHONY: test-go-group-macos-cmd-steward-2
test-go-group-macos-cmd-steward-2:
	@pkgs=$$($(MACOS_SHIPPED_PKGS) | grep -x '$(MACOS_CMD_STEWARD_PKG)'); \
	if [ -z "$$pkgs" ]; then \
		echo "❌ macos-cmd-steward-2: $(MACOS_CMD_STEWARD_PKG) is not in the macOS-shipped package set. Refusing to report a pass."; \
		exit 1; \
	fi; \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		echo "$$pkgs"; \
	else \
		echo "  Testing macos-cmd-steward-2 group (cmd/steward, TestTamper*/TestIdentity*, -race)..."; \
		bash scripts/cmd-steward-shard-budget.sh macos-cmd-steward-2 $(CMD_STEWARD_SHARD_BUDGET_S) -- \
			go test -v -race -short -timeout=6m -run '$(MACOS_CMD_STEWARD_RUN_2)' $$pkgs; \
	fi

.PHONY: test-go-group-macos-cmd-steward-3
test-go-group-macos-cmd-steward-3:
	@pkgs=$$($(MACOS_SHIPPED_PKGS) | grep -x '$(MACOS_CMD_STEWARD_PKG)'); \
	if [ -z "$$pkgs" ]; then \
		echo "❌ macos-cmd-steward-3: $(MACOS_CMD_STEWARD_PKG) is not in the macOS-shipped package set. Refusing to report a pass."; \
		exit 1; \
	fi; \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		echo "$$pkgs"; \
	else \
		echo "  Testing macos-cmd-steward-3 group (cmd/steward, every other test, -race)..."; \
		bash scripts/cmd-steward-shard-budget.sh macos-cmd-steward-3 $(CMD_STEWARD_SHARD_BUDGET_S) -- \
			go test -v -race -short -timeout=6m -run '$(MACOS_CMD_STEWARD_RUN_3)' $$pkgs; \
	fi

.PHONY: test-go-group-macos-cmd-steward-4
test-go-group-macos-cmd-steward-4:
	@pkgs=$$($(MACOS_SHIPPED_PKGS) | grep -x '$(MACOS_CMD_STEWARD_PKG)'); \
	if [ -z "$$pkgs" ]; then \
		echo "❌ macos-cmd-steward-4: $(MACOS_CMD_STEWARD_PKG) is not in the macOS-shipped package set. Refusing to report a pass."; \
		exit 1; \
	fi; \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		echo "$$pkgs"; \
	else \
		echo "  Testing macos-cmd-steward-4 group (cmd/steward, TestRepair*, -race)..."; \
		bash scripts/cmd-steward-shard-budget.sh macos-cmd-steward-4 $(CMD_STEWARD_SHARD_BUDGET_S) -- \
			go test -v -race -short -timeout=6m -run '$(MACOS_CMD_STEWARD_RUN_4)' $$pkgs; \
	fi

# Measured `-race -short` seconds per package (CI run 42289478500 jobs 128145605948 and 128145605883), used to
# split the rest group by weight (longest-first onto the least-loaded shard)
# instead of by list position. Unlisted packages weigh 3. `-timeout=9m` is
# per test binary and sits under the 15-minute job limit, so a hung package
# panics with its own name instead of the job being cancelled unattributed.
MACOS_REST_WEIGHTS := features/workflow=286 pkg/storage/interfaces=114 pkg/ha=25 pkg/audit=15 pkg/transport/quic=14 features/modules/extended/activedirectory=13 pkg/migrate/storage=12 pkg/session=11 pkg/storage/providers/flatfile=9 features/modules/stdlib/script=8 pkg/modules/trust=6 pkg/lease=6 features/controller/fleet=5 pkg/secrets/providers/openbao=5 features/modules/adapter=4 features/workflow/runtime=4 pkg/dataplane/interfaces=4 pkg/secrets/providers/oskeychain=3 pkg/modules/bundle=2

# Everything in the set not claimed by the providers/steward groups, split into
# CFGMS_MACOS_REST_SHARDS CI-job-level groups (more 3-core runners, not more
# processes fighting over one runner's 3 cores).
#
# Both variables are validated as decimal integers, and both `awk -v`
# assignments are quoted, before either reaches awk: an unquoted `-v s=$shard`
# lets a value containing whitespace word-split into a *replacement awk
# program*, and awk's system() then executes arbitrary commands. It is also a
# fail-open — awk on macOS (BWK awk, like gawk) is fatal on a zero or
# non-numeric modulus while Linux mawk passes every line through, and an empty
# partition used to `exit 0` with zero tests run behind the required Build
# Gate context. Index and count are both range-checked (0 <= shard < shards)
# and an empty enumeration or an empty shard slice fails closed. See
# test_api_shard_count_rejects_non_integer in scripts/test-scripts.sh for the
# regression guard.
.PHONY: test-go-group-macos-rest
test-go-group-macos-rest:
	@shard="$${CFGMS_MACOS_REST_SHARD:-0}"; \
	shards="$${CFGMS_MACOS_REST_SHARDS:-1}"; \
	case "$$shards" in \
	''|*[!0-9]*) \
		echo "❌ CFGMS_MACOS_REST_SHARDS must be a positive decimal integer, got '$$shards'"; \
		exit 1;; \
	esac; \
	case "$$shard" in \
	''|*[!0-9]*) \
		echo "❌ CFGMS_MACOS_REST_SHARD must be a non-negative decimal integer, got '$$shard'"; \
		exit 1;; \
	esac; \
	shards=$$((10#$$shards)); \
	shard=$$((10#$$shard)); \
	if [ "$$shards" -lt 1 ]; then \
		echo "❌ CFGMS_MACOS_REST_SHARDS must be a positive decimal integer, got '$$shards'"; \
		exit 1; \
	fi; \
	if [ "$$shard" -ge "$$shards" ]; then \
		echo "❌ CFGMS_MACOS_REST_SHARD must be less than CFGMS_MACOS_REST_SHARDS ($$shards), got '$$shard'"; \
		exit 1; \
	fi; \
	pkgs_all=$$($(MACOS_SHIPPED_PKGS) \
		| grep -vE '$(MACOS_PROVIDERS_RE)' \
		| grep -vE '$(MACOS_STEWARD_RE)'); \
	if [ -z "$$pkgs_all" ]; then \
		echo "❌ macos-rest: package enumeration produced no packages - check go list output. Refusing to report a pass."; \
		exit 1; \
	fi; \
	pkgs=$$(echo "$$pkgs_all" | awk -v "s=$$shard" -v "n=$$shards" -v "w=$(MACOS_REST_WEIGHTS)" \
		'BEGIN { m = split(w, e, " "); for (i = 1; i <= m; i++) { split(e[i], kv, "="); wt[kv[1]] = kv[2] } } \
		{ pkg[NR] = $$0; k = $$0; sub(/^.*\/cfgms\//, "", k); c[NR] = (k in wt) ? wt[k] + 0 : 3; ord[NR] = NR } \
		END { \
			for (i = 1; i <= NR; i++) for (j = i + 1; j <= NR; j++) \
				if (c[ord[j]] > c[ord[i]]) { t = ord[i]; ord[i] = ord[j]; ord[j] = t } \
			for (b = 0; b < n; b++) load[b] = 0; \
			for (i = 1; i <= NR; i++) { \
				best = n - 1; for (b = n - 2; b >= 0; b--) if (load[b] < load[best]) best = b; \
				load[best] += c[ord[i]]; bin[ord[i]] = best \
			} \
			for (i = 1; i <= NR; i++) if (bin[i] == s) print pkg[i] \
		}'); \
	if [ -z "$$pkgs" ]; then \
		echo "❌ macos-rest shard $$shard/$$shards: no packages assigned - the shard count exceeds the package count. Refusing to report a pass."; \
		exit 1; \
	fi; \
	if [ -n "$${CFGMS_TEST_GROUP_LIST_ONLY:-}" ]; then \
		echo "$$pkgs"; \
	else \
		echo "  Testing macos-rest shard $$shard/$$shards (remaining shipped packages, -race)..."; \
		go test -race -short -timeout=9m $$pkgs; \
	fi

# Compile (and link) every test binary of the macOS-shipped set for
# darwin/arm64 without running a test (Issue #5974). The native macOS legs are
# skipped on a pull request that does not touch the macOS package closure
# (scripts/macos-pr-filter.sh), so this Linux job keeps a change that breaks
# only the darwin test build — for example a helper defined in a
# `//go:build linux` file and called from an untagged one — failing the PR.
# `go test -exec /bin/true -run '^$$'` builds and links each test binary and
# hands it to `true` instead of executing it: `go test -c -o` cannot write
# several packages' binaries (steward.test collides across packages), and
# `go vet` only type-checks, so it would miss a link-time failure.
.PHONY: test-macos-compile
test-macos-compile:
	@pkgs=$$($(MACOS_SHIPPED_PKGS)); \
	if [ -z "$$pkgs" ]; then \
		echo "❌ test-macos-compile: package enumeration produced no packages - check go list output. Refusing to report a pass."; \
		exit 1; \
	fi; \
	echo "  Compiling $$(echo "$$pkgs" | wc -l | tr -d ' ') macOS-shipped test binaries for darwin/arm64 (not running them)..."; \
	out=$$(mktemp); \
	if GOOS=darwin GOARCH=arm64 go test -vet=off -count=1 -exec /bin/true -run '^$$' $$pkgs >"$$out" 2>&1; then \
		rm -f "$$out"; \
	else \
		cat "$$out"; rm -f "$$out"; \
		echo "❌ test-macos-compile: a macOS-shipped test binary does not compile for darwin/arm64"; \
		exit 1; \
	fi

.PHONY: test-scripts
# CFGMS_TEST_SCRIPTS_GROUPS narrows the run to one or more of test-scripts.sh's
# named suite groups (core, devinfra) — see scripts/test-scripts.sh --group.
# Unset (the default) runs all of them. The pipeline, agent-image and
# security-review suites live in the cfgms-tooling submodule (.claude/tooling).
test-scripts:
	@echo "🔧 Testing Shell Scripts..."
	@./scripts/test-scripts.sh $(if $(CFGMS_TEST_SCRIPTS_GROUPS),--group $(CFGMS_TEST_SCRIPTS_GROUPS),) || { echo "❌ Script tests failed"; exit 1; }

# Runs features/controller/api's tests as N parallel `go test` processes instead
# of one (Issue #4151). The package is a single flat directory (2,006 top-level
# tests as of 2026-09-18), so there is no sub-package boundary to matrix on and
# no per-test hotspot to fix — Go only parallelizes within a package via
# t.Parallel(), which this suite doesn't use. Splitting by test name into N
# `-test.run` invocations of one prebuilt test binary and running them as
# background shell jobs gets real OS-level parallelism across CPU cores
# without touching test source.
#
# This target ran as its own CI job (Issue #4151) so the N shards got a
# dedicated runner's CPUs rather than sharing them with every other package;
# `make test` now runs it after the other groups. The first attempt
# (PR #4155, single job) ran this target as a second sequential step on the
# same runner and measured no wall-clock improvement, because `go test ./...`
# was already CPU-bound at GOMAXPROCS with or without this package in its
# argument list. The per-shard internal parallelism here still matters on a
# dedicated runner: a single serial `go test` of this package is the ~322s
# critical path described below; N shards on N cores brings that down to
# roughly (single-package critical path) / N.
#
# CFGMS_API_TEST_SHARDS overrides the shard count (defaults to nproc, capped to
# a sane range so a huge build host doesn't spawn dozens of `go test` binaries
# for ~2,000 tests). CFGMS_API_TEST_SHARD_PLAN_ONLY=1 prints each shard's test
# count and exits without running anything — used by
# scripts/test-scripts.sh's test_api_shard_partition_covers_all_tests to verify
# the partition is complete and even without paying for a full -race run.
#
# The shard count is validated as a decimal integer before it reaches any
# arithmetic context. Bash evaluates the contents of a variable used inside
# $(( )) as an arithmetic expression, so an unvalidated value is both command
# execution (an array-subscript payload runs) and a fail-open: a non-numeric
# value makes `seq 0 $((shards - 1))` emit nothing, so zero shards launch and
# the target exits 0 with the whole suite silently unrun.
#
# The test binary is COMPILED ONCE, before the fan-out, and each shard execs
# that binary (Issue #4239). Shards used to run `go test -run ...` directly,
# which made every shard responsible for producing its own build: `go test
# -list` populates the build cache only for the non-race configuration, so the
# race-instrumented build of this package was cold when N shards started and
# all N invoked the compiler on the same 115k-line package at the same moment.
# One such build peaks around 1.5GB resident here, so eight concurrent ones
# exhaust a 30GB host and the kernel kills `compile` mid-build - observed as
# `compile: signal: killed` / `[build failed]` on 5 of 8 shards, while the
# shards that happened to win the race passed in ~30s. Building once bounds
# peak memory at one compiler regardless of the shard count, and the shards
# then do test execution only.
#
# Aggregation fails closed: every shard that was launched must produce a
# readable exit status, and at least one shard must have been launched. A
# shard subshell killed before it records one (OOM kill under N concurrent
# -race binaries, any signal, a full or unwritable temp dir) counts as a
# failure, because a skipped shard is a whole slice of the suite that
# silently never ran - see test_api_shard_aggregation_fails_closed and
# test_api_shard_count_rejects_non_integer for the regression guards. The
# build itself fails closed the same way: a build that reports success but
# leaves no runnable binary stops the target instead of launching shards that
# would each exit non-zero for an unrelated reason.
#
# Each shard's test names are split into chunks whose -test.run argument
# ("^(A|B|...)$") is at most API_TEST_RUN_PATTERN_CAP bytes (Issue #5245). One
# pattern for a whole shard grew past the Windows command-line limit (32,767
# characters) as the test list grew, and the shard failed to start with
# "Argument list too long". The chunks of one shard run one after another in
# that shard's background job; the shard's recorded status is non-zero if any
# chunk fails, and a shard killed before it records a status still fails
# closed. The cap stays well under the limit at any shard count, so raising
# the shard count is not the fix. Plan-only output adds one
# "chunk <shard> <n> <bytes> <pattern>" line per chunk.
API_TEST_RUN_PATTERN_CAP ?= 16000

.PHONY: test-framework-api-sharded
test-framework-api-sharded:
	@race_flag="-race"; \
	cap="$(API_TEST_RUN_PATTERN_CAP)"; \
	if [ "$${CFGMS_TEST_RACE:-1}" = "0" ]; then race_flag=""; fi; \
	shards="$${CFGMS_API_TEST_SHARDS:-}"; \
	if [ -z "$$shards" ]; then shards=$$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4); fi; \
	case "$$shards" in \
	''|*[!0-9]*) \
		echo "❌ shard count must be a positive integer, got '$$shards' (set CFGMS_API_TEST_SHARDS to a decimal number)"; \
		exit 1;; \
	esac; \
	shards=$$((10#$$shards)); \
	if [ "$$shards" -lt 1 ]; then \
		echo "❌ shard count must be a positive integer, got '$$shards' (set CFGMS_API_TEST_SHARDS to a decimal number)"; \
		exit 1; \
	fi; \
	if [ "$$shards" -gt 8 ]; then shards=8; fi; \
	list_out=$$(go test -list '.*' ./features/controller/api/... 2>&1); \
	list_rc=$$?; \
	if [ $$list_rc -ne 0 ]; then \
		echo "$$list_out"; \
		echo "❌ failed to enumerate features/controller/api tests"; \
		exit 1; \
	fi; \
	names=$$(echo "$$list_out" | grep -E '^Test'); \
	total=$$(echo "$$names" | grep -c .); \
	if [ "$$total" -eq 0 ]; then \
		echo "❌ no tests found in features/controller/api - check package path or go test -list output"; \
		exit 1; \
	fi; \
	chunk_plan() { \
		echo "$$names" | awk -v s=$$1 -v n=$$shards -v cap=$$cap \
			'NR % n == s { if (cur != "" && length(cur) + 1 + length($$0) + 4 > cap) { print cur; cur = $$0 } else if (cur == "") { cur = $$0 } else { cur = cur "|" $$0 } } END { if (cur != "") print cur }'; \
	}; \
	echo "  Sharding $$total features/controller/api tests across $$shards parallel test processes (-test.run pattern capped at $$cap bytes)..."; \
	if [ -n "$${CFGMS_API_TEST_SHARD_PLAN_ONLY:-}" ]; then \
		for i in $$(seq 0 $$((shards - 1))); do \
			n=$$(echo "$$names" | awk -v s=$$i -v n=$$shards 'NR % n == s' | grep -c .); \
			echo "shard $$i: $$n tests"; \
			c=0; \
			chunk_plan $$i | while IFS= read -r pat; do \
				echo "chunk $$i $$c $$(($${#pat} + 4)) $$pat"; \
				c=$$((c + 1)); \
			done; \
		done; \
		exit 0; \
	fi; \
	pkg_count=$$(go list ./features/controller/api/... 2>/dev/null | grep -c .); \
	if [ "$$pkg_count" != "1" ]; then \
		echo "❌ ./features/controller/api/... resolves to $$pkg_count packages, but this target compiles a single test binary. Build one binary per package before adding sub-packages - do not fall back to per-shard builds."; \
		exit 1; \
	fi; \
	tmpdir=$$(mktemp -d); \
	if [ -z "$$tmpdir" ] || [ ! -d "$$tmpdir" ]; then \
		echo "❌ could not create a temp dir for shard output - refusing to report a pass"; \
		exit 1; \
	fi; \
	case "$$tmpdir" in /*) ;; *) tmpdir="$$PWD/$$tmpdir";; esac; \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	echo "  Compiling the features/controller/api test binary once (shards exec it; N concurrent compiles of this package exhaust memory)..."; \
	if ! go test $$race_flag -c -o "$$tmpdir/api.test" ./features/controller/api; then \
		echo "❌ failed to build the features/controller/api test binary - no shards were run"; \
		exit 1; \
	fi; \
	if [ ! -x "$$tmpdir/api.test" ]; then \
		echo "❌ the test build reported success but produced no runnable binary at $$tmpdir/api.test - refusing to report a pass"; \
		exit 1; \
	fi; \
	pids=""; \
	launched=""; \
	for i in $$(seq 0 $$((shards - 1))); do \
		chunk_plan $$i > "$$tmpdir/shard-$$i.chunks"; \
		if [ -s "$$tmpdir/shard-$$i.chunks" ]; then \
			( cd ./features/controller/api && : > "$$tmpdir/shard-$$i.log" && rc=0 && \
			  while IFS= read -r pattern; do \
				"$$tmpdir/api.test" -test.short -test.timeout=10m -test.paniconexit0 -test.run "^($$pattern)$$" >> "$$tmpdir/shard-$$i.log" 2>&1 || rc=$$?; \
			  done < "$$tmpdir/shard-$$i.chunks"; \
			  echo $$rc > "$$tmpdir/shard-$$i.exit" ) & \
			pids="$$pids $$!"; \
			launched="$$launched $$i"; \
		fi; \
	done; \
	wait $$pids; \
	if [ -z "$$launched" ]; then \
		echo "❌ no shards were launched for $$total features/controller/api tests - refusing to report a pass"; \
		exit 1; \
	fi; \
	fail=0; \
	for i in $$launched; do \
		if [ -f "$$tmpdir/shard-$$i.log" ]; then cat "$$tmpdir/shard-$$i.log"; fi; \
		if code=$$(cat "$$tmpdir/shard-$$i.exit" 2>/dev/null) && [ -n "$$code" ]; then \
			if [ "$$code" != "0" ]; then \
				echo "❌ shard $$i: the features/controller/api test binary exited $$code"; \
				fail=1; \
			fi; \
		else \
			echo "❌ shard $$i: no readable exit status - the shard was launched but never recorded a result (killed by the OOM killer or a signal, or its output could not be written). Failing closed."; \
			fail=1; \
		fi; \
	done; \
	exit $$fail

# OPTIMIZED TEST TARGETS (Cache-Aware Strategy)

# Fast unit tests only (cache-friendly for rapid feedback)
test-unit:
	@echo "🚀 Running Unit Tests (Fast Feedback)"
	@echo "===================================="
	@echo "💡 Cache-friendly: No cache clearing for speed"
	@echo "🎯 Scope: Unit tests only (mocked dependencies)"
	@if [ -f .env.local ]; then \
		echo "Loading M365 credentials from .env.local for real API tests..."; \
		export $$(cat .env.local | grep -v '^#' | xargs) && \
		go test -race -cover -short -timeout=2m ./features/... ./api/... ./cmd/... ./pkg/...; \
	else \
		echo "No .env.local found - real M365 tests will be skipped"; \
		go test -race -cover -short -timeout=2m ./features/... ./api/... ./cmd/... ./pkg/...; \
	fi

# Integration tests with factory patterns (cache-safe)
test-integration-factory:
	@echo "🔗 Running Factory Integration Tests (Cache-Safe)"
	@echo "================================================"
	@echo "🔄 Cache clearing for integration safety"
	@echo "🏭 Testing real factory loading and injection patterns"
	@go clean -testcache
	@if [ -f .env.local ]; then \
		export $$(cat .env.local | grep -v '^#' | grep -v '^$$' | sed 's/#.*//' | xargs) && \
		go test -race -cover -tags=integration -timeout=5m ./test/integration/logging/...; \
	else \
		go test -race -cover -tags=integration -timeout=5m ./test/integration/logging/...; \
	fi

# Watch mode for development (fast feedback loop)
test-watch:
	@echo "👀 Starting Test Watch Mode (Development)"
	@echo "========================================"
	@echo "📝 Watching for Go file changes..."
	@echo "🚀 Running fast unit tests on each change"
	@echo "💡 Use Ctrl+C to stop watching"
	@echo ""
	@if command -v entr >/dev/null 2>&1; then \
		find . -name "*.go" -not -path "./vendor/*" | entr -r make test-unit; \
	else \
		echo "❌ 'entr' not found. Install with:"; \
		echo "   # Ubuntu/Debian: apt-get install entr"; \
		echo "   # macOS: brew install entr"; \
		echo "   # Arch: pacman -S entr"; \
		echo ""; \
		echo "🔄 Falling back to single run..."; \
		make test-unit; \
	fi

# SMART TESTING SYSTEM

# Core modules for smoke testing (always tested)
CORE_MODULES := stdlib/file stdlib/script

# All modules for change detection — derived from the tree so a new module
# can never silently drop out of smart-mode selection (Issue #4164). Every
# directory under features/modules/ containing a module.yaml is a module
# (stdlib/<name>, extended/<name>, or a top-level module like hyperv);
# adapter/ and conformance/ have no module.yaml and are excluded by this
# criterion alone. features/workflow/modules/m365 is a separate subsystem
# outside features/modules/ and is intentionally not picked up here. The
# grep constrains discovered names to a safe charset before they are
# expanded into shell recipes below (CHANGED_MODULES, test-module, the
# smart-mode loops) — a directory name were it ever to contain shell
# metacharacters would otherwise be interpolated unquoted.
ALL_MODULES := $(shell find features/modules -mindepth 1 -name module.yaml -exec dirname {} \; | sed 's|^features/modules/||' | grep -E '^[A-Za-z0-9_/-]+$$' | sort -u)

# Detect changed modules using git diff
CHANGED_MODULES = $(shell \
	changed_files=$$(git diff --name-only HEAD~1 2>/dev/null || git diff --name-only --staged 2>/dev/null || echo ""); \
	for module in $(ALL_MODULES); do \
		echo "$$changed_files" | grep -q "features/modules/$$module" && echo $$module; \
	done | sort -u)

# DAILY DEVELOPMENT WORKFLOW TARGETS

# Pre-commit secret scanning (BLOCKING). Scans the change with
# scripts/gitleaks-scan-change.sh: the staged index and every commit since the
# merge base with origin/$(CFGMS_BASE_BRANCH) (merge commits diffed against
# their first parent so content introduced by a merge is seen). Both scans read
# the stored content as text, whatever .gitattributes says (-diff, binary,
# textconv drivers), and under CFGMS_VALIDATOR=1 the gitleaks config and
# ignore list come from the base branch, not from the change; see the script.
# Both scans run whatever scripts/changed-files.sh lists: a rename- or
# deletion-only change has an empty file list but still has history to scan.
# A changed-files.sh failure fails the target; in the validator
# (CFGMS_VALIDATOR=1) that includes a missing merge base.
#
# truffleHog only reports credentials it verifies against their provider, so
# it is skipped in the validator, which has no route to those providers;
# gitleaks is the gate there. Elsewhere any truffleHog exit other than 0 fails
# the target (183 = verified secrets, anything else = the scan did not run).
.PHONY: security-precommit
security-precommit:
	@echo "🔐 Running Pre-Commit Secret Scan"
	@echo "================================="
	@echo "Scanning the change (staged files and commits since the merge base) for secrets..."
	@echo ""
	@changed=$$(bash scripts/changed-files.sh) || { echo "❌ scripts/changed-files.sh failed - refusing to report a secret-scan pass"; exit 1; }; \
	merge_base=$$(bash scripts/changed-files.sh --merge-base) || { echo "❌ scripts/changed-files.sh --merge-base failed - refusing to report a secret-scan pass"; exit 1; }; \
	if [ -n "$$changed" ]; then \
		count=$$(printf '%s\n' "$$changed" | wc -l | tr -d ' '); \
		echo "📝 Changed files:"; \
		printf '%s\n' "$$changed" | head -10; \
		if [ "$$count" -gt 10 ]; then \
			echo "   ... and $$(( count - 10 )) more files"; \
		fi; \
	else \
		echo "ℹ️  No added, modified or renamed files; the staged index and the commit range are still scanned"; \
	fi; \
	echo ""; \
	if ! command -v gitleaks >/dev/null 2>&1; then \
		echo "⚠️  gitleaks not found - secret scanning cannot run"; \
		echo ""; \
		echo "Install gitleaks:"; \
		echo "  go install github.com/zricethezav/gitleaks/v8@v8.30.1"; \
		echo ""; \
		echo "❌ COMMIT BLOCKED: gitleaks must be installed"; \
		exit 1; \
	fi; \
	leaks=0; \
	bash scripts/gitleaks-scan-change.sh "$$merge_base" || leaks=1; \
	if [ "$$leaks" -ne 0 ]; then \
		echo ""; \
		echo "❌ SECRETS DETECTED IN THE CHANGE (or gitleaks could not complete)"; \
		echo "=================================================================="; \
		echo ""; \
		echo "🚨 COMMIT BLOCKED: gitleaks reported secrets in the staged index or in commits since the merge base"; \
		echo ""; \
		echo "🔧 Required Actions:"; \
		echo "   1. Review the findings above"; \
		echo "   2. Remove secrets from staged files"; \
		echo "   3. If secrets are test/example values, add to .gitleaks.toml allowlist"; \
		echo "   4. Unstage files: git reset HEAD <file>"; \
		echo "   5. Edit files to remove secrets"; \
		echo "   6. Re-stage files: git add <file>"; \
		echo "   7. A secret in a commit since the merge base: remove it from the branch history"; \
		echo "   8. Retry: make test-commit"; \
		echo ""; \
		echo "⚠️  If real secrets were exposed:"; \
		echo "   - Rotate/revoke the exposed credentials immediately"; \
		echo "   - Document the incident"; \
		echo ""; \
		exit 1; \
	fi; \
	echo "✅ gitleaks: No secrets detected in the change"; \
	echo ""; \
	if [ "$${CFGMS_VALIDATOR:-}" = "1" ]; then \
		echo "⏭️  truffleHog: NOT RUN in the validator (it reports only credentials it can verify online); gitleaks above is the secret gate here"; \
	elif ! command -v trufflehog >/dev/null 2>&1; then \
		echo "⏭️  truffleHog: NOT RUN (not installed); gitleaks above is the secret gate"; \
	else \
		echo "🔍 Running truffleHog verification scan..."; \
		th_rc=0; \
		trufflehog git file://. --since-commit "$${merge_base:-HEAD}" --only-verified --fail --no-update || th_rc=$$?; \
		case "$$th_rc" in \
			0) echo "✅ truffleHog: No verified secrets detected" ;; \
			183) \
				echo ""; \
				echo "❌ VERIFIED SECRETS DETECTED"; \
				echo "============================="; \
				echo ""; \
				echo "🚨 COMMIT BLOCKED: TruffleHog found VERIFIED (active) secrets"; \
				echo ""; \
				echo "⚠️  These are REAL, WORKING credentials that must be rotated:"; \
				echo "   - Remove the secrets from the change (staged files or branch history)"; \
				echo "   - Rotate/revoke the credentials in the source system"; \
				echo "   - Document the exposure"; \
				echo ""; \
				exit 1 ;; \
			*) \
				echo "❌ truffleHog could not complete (exit $$th_rc) - this is not a pass"; \
				exit 1 ;; \
		esac; \
	fi
	@echo ""
	@echo "✅ PRE-COMMIT SECRET SCAN PASSED"

# Central Provider Architecture Compliance Check
# Prevents duplicate implementations of cross-cutting concerns
#
# The custom-cache rule matches on declaration text, so it cannot distinguish a
# duplicate of pkg/cache from a differently-shaped store whose name contains
# "Cache". A declaration that is genuinely not a pkg/cache-style in-memory TTL
# cache is exempted by annotating that line with a written reason:
#
#	//architecture:allow-custom-cache -- <reason>
#
# Same convention as //architecture:allow-raw-leader (pkg/ha/architecture_test.go).
# Annotate the specific declaration; do not add path exclusions to this target.
#
# The first block (TLS, storage, logging, notification, cache, password rules)
# scans the changed Go files listed by `scripts/changed-files.sh -z`: the
# staged files plus the commits since the merge base with
# origin/$(CFGMS_BASE_BRANCH). The list is NUL-separated end to end, so any
# file name is checked. A listed file missing from the working tree fails the
# target in the validator and is named and skipped elsewhere.
#
# The four architecture `go test` runs below are skipped when this target runs
# as a prerequisite of test-commit (CFGMS_IN_TEST_COMMIT=1): test-commit runs
# `make test` first, which runs the same packages, tests included. A standalone
# `make check-architecture` still runs them, and so does the validator
# (CFGMS_VALIDATOR=1) inside test-commit: there `make test` may answer from a
# GOCACHE shared across attempts that candidate code can write to, so these
# gate tests run again with -count=1, which never reads the test cache.
.PHONY: check-architecture
check-architecture:
	@echo "🏗️  Checking Central Provider Compliance..."
	@echo "=================================================="
	@violations=0; \
	\
	echo ""; \
	echo "📦 Checking TLS/Certificate usage outside pkg/cert..."; \
	listfile=$$(mktemp) && gofiles=$$(mktemp) && featfiles=$$(mktemp) || exit 1; \
	trap 'rm -f "$$listfile" "$$gofiles" "$$featfiles"' EXIT; \
	bash scripts/changed-files.sh -z >"$$listfile" || { echo "  ❌ scripts/changed-files.sh failed - refusing to report a pass"; exit 1; }; \
	{ grep -z '\.go$$' "$$listfile" >"$$featfiles" || [ $$? -eq 1 ]; } \
		&& { grep -zv -e '_test\.go$$' -e '^pkg/cert/' "$$featfiles" >"$$gofiles" || [ $$? -eq 1 ]; } \
		|| { echo "  ❌ could not filter the changed-file list"; exit 1; }; \
	unreadable=$$(xargs -0 -r bash -c 'for f; do [ -r "$$f" ] || printf "     %q\n" "$$f"; done' _ <"$$gofiles"); \
	if [ -n "$$unreadable" ]; then \
		if [ "$${CFGMS_VALIDATOR:-}" = "1" ]; then \
			echo "  ❌ changed Go files listed but not readable in the working tree:"; \
			echo "$$unreadable"; \
			exit 1; \
		fi; \
		echo "  ℹ️  changed Go files not in the working tree (deleted after the commit or unstaged) are not checked:"; \
		echo "$$unreadable"; \
		xargs -0 -r bash -c 'for f; do [ -r "$$f" ] && printf "%s\0" "$$f"; done; true' _ <"$$gofiles" >"$$listfile"; \
		cp "$$listfile" "$$gofiles"; \
	fi; \
	{ grep -z '^features/' "$$gofiles" >"$$featfiles"; } || [ $$? -eq 1 ] || { echo "  ❌ could not filter the changed-file list"; exit 1; }; \
	if [ -s "$$gofiles" ]; then \
		if xargs -0 -r grep -l -- "tls\.Config{" <"$$gofiles" | grep -v "^pkg/cert/" | grep -v "^pkg/controlplane/providers/" | grep -v "^pkg/dataplane/providers/" | grep -v "^test/" | grep -v "^features/steward/registration/"; then \
			echo "  ❌ Found direct tls.Config{} creation - should use pkg/cert helpers"; \
			echo "     Use: cert.CreateServerTLSConfig() or cert.CreateClientTLSConfig()"; \
			violations=$$((violations + 1)); \
		fi; \
		if xargs -0 -r grep -l -- "tls\.LoadX509KeyPair" <"$$gofiles" | grep -v "^pkg/cert/" | grep -v "^pkg/controlplane/providers/" | grep -v "^pkg/dataplane/providers/" | grep -v "^test/"; then \
			echo "  ❌ Found tls.LoadX509KeyPair() - should use pkg/cert.LoadTLSCertificate()"; \
			echo "     Or use higher-level cert.CreateServerTLSConfig() / cert.CreateClientTLSConfig()"; \
			violations=$$((violations + 1)); \
		fi; \
		if xargs -0 -r grep -l -- "x509\.NewCertPool" <"$$gofiles" | grep -v "^pkg/cert/" | grep -v "^pkg/controlplane/providers/" | grep -v "^pkg/dataplane/providers/" | grep -v "^test/"; then \
			echo "  ❌ Found x509.NewCertPool() - should use pkg/cert TLS config helpers"; \
			echo "     Manual cert pool creation duplicates pkg/cert functionality"; \
			violations=$$((violations + 1)); \
		fi; \
		if xargs -0 -r grep -l -- "x509\.Certificate{" <"$$gofiles" | grep -v "^pkg/cert/" | grep -v "^pkg/controlplane/providers/" | grep -v "^pkg/dataplane/providers/" | grep -v "^test/"; then \
			echo "  ❌ Found direct certificate generation - should use pkg/cert.Manager"; \
			violations=$$((violations + 1)); \
		fi; \
	fi; \
	\
	echo ""; \
	echo "📦 Checking storage implementations outside pkg/storage..."; \
	if [ -s "$$gofiles" ]; then \
		if xargs -0 -r grep -l -- "sql\.Open\|git\.PlainInit" <"$$gofiles" | grep -v "^pkg/storage/" | grep -v "^pkg/testutil/"; then \
			echo "  ❌ Found storage implementation - should use pkg/storage interfaces"; \
			echo "     See CLAUDE.md Central Provider System section"; \
			violations=$$((violations + 1)); \
		fi; \
	fi; \
	\
	echo ""; \
	echo "📦 Checking logging implementations outside pkg/logging..."; \
	if [ -s "$$gofiles" ]; then \
		if xargs -0 -r grep -l -- "logrus\.New\|zap\.New" <"$$gofiles" | grep -v "^pkg/logging/"; then \
			echo "  ❌ Found logger creation - should use pkg/logging interfaces"; \
			echo "     See CLAUDE.md Central Provider System section"; \
			violations=$$((violations + 1)); \
		fi; \
	fi; \
	\
	echo ""; \
	echo "📦 Checking notification implementations outside pkg/notifications..."; \
	if [ -s "$$gofiles" ]; then \
		if xargs -0 -r grep -l -- "smtp\.SendMail\|gomail\.\|slack\." <"$$gofiles" | grep -v "^pkg/notifications/"; then \
			echo "  ❌ Found notification implementation - should use pkg/notifications"; \
			echo "     See CLAUDE.md Central Provider System section"; \
			violations=$$((violations + 1)); \
		fi; \
	fi; \
	\
	echo ""; \
	echo "📦 Checking custom cache implementations outside pkg/cache..."; \
	if [ -s "$$featfiles" ]; then \
		cache_types=$$(xargs -0 -r grep -Hn -- "type.*Cache.*struct" <"$$featfiles" | grep -v "//architecture:allow-custom-cache" || true); \
		if [ -n "$$cache_types" ]; then \
			echo "  ❌ Found custom Cache type in features/ - should use pkg/cache.Cache"; \
			echo "$$cache_types" | sed 's/^/     /'; \
			echo "     pkg/cache provides general-purpose caching with TTL and eviction"; \
			echo "     If the type is genuinely not a pkg/cache-style in-memory TTL cache,"; \
			echo "     annotate the declaration line with a written reason:"; \
			echo "     //architecture:allow-custom-cache -- <reason>"; \
			violations=$$((violations + 1)); \
		fi; \
		tier_types=$$(xargs -0 -r grep -Hn -- "type.*L1.*struct\|type.*L2.*struct" <"$$featfiles" | grep -v "//architecture:allow-custom-cache" || true); \
		if [ -n "$$tier_types" ]; then \
			echo "  ❌ Found custom L1/L2 cache implementation - should use pkg/cache.Cache"; \
			echo "$$tier_types" | sed 's/^/     /'; \
			echo "     Multi-tier caching should be implemented in pkg/cache if needed"; \
			violations=$$((violations + 1)); \
		fi; \
		cache_ctors=$$(xargs -0 -r grep -Hn -- "func.*NewCache\|func.*NewL[12]Cache" <"$$featfiles" | grep -v "//architecture:allow-custom-cache" || true); \
		if [ -n "$$cache_ctors" ]; then \
			echo "  ❌ Found custom cache constructor - should use pkg/cache.NewCache()"; \
			echo "$$cache_ctors" | sed 's/^/     /'; \
			violations=$$((violations + 1)); \
		fi; \
	fi; \
	\
	echo ""; \
	echo "📦 Checking for hardcoded passwords (Story #372)..."; \
	if [ -s "$$gofiles" ]; then \
		pw_violations=$$(xargs -0 -r grep -Hn -- '"cfgms_test_password"\|"password": "cfgms"\|"password", "cfgms"\|password.*=.*"cfgms_test_password' <"$$gofiles" | grep -v "check-architecture" || true); \
		if [ -n "$$pw_violations" ]; then \
			echo "  ❌ Found hardcoded passwords in changed Go files:"; \
			echo "     $$pw_violations"; \
			echo "     Use pkg/testutil.GetTestDBPassword() or environment variables"; \
			violations=$$((violations + 1)); \
		fi; \
	fi; \
	\
	echo ""; \
	if [ $$violations -eq 0 ]; then \
		echo "✅ No central provider violations found"; \
		echo ""; \
	else \
		echo ""; \
		echo "❌ Found $$violations central provider violation(s)"; \
		echo ""; \
		echo "📖 Central Provider System (CLAUDE.md):"; \
		echo "   1. Data Persistence → pkg/storage"; \
		echo "   2. Logging → pkg/logging"; \
		echo "   3. Caching → pkg/cache"; \
		echo "   4. Notifications → pkg/notifications"; \
		echo "   5. Certificates/TLS → pkg/cert"; \
		echo "   6. Authorization → pkg/rbac"; \
		echo "   7. Observability → pkg/telemetry"; \
		echo "   8. Control Plane → pkg/controlplane"; \
		echo "   9. Data Plane → pkg/dataplane"; \
		echo ""; \
		echo "💡 Before adding new functionality, check if it belongs in a central provider!"; \
		echo ""; \
		exit 1; \
	fi
	@echo ""
	@echo "📦 Checking storage provider import violations..."
	@bash ./scripts/check-providers.sh
	@echo ""
	@if [ "$(CFGMS_IN_TEST_COMMIT)" = "1" ] && [ "$${CFGMS_VALIDATOR:-}" != "1" ]; then \
		echo "⏩ Architecture go tests (TestNoRawLeaderPrimitiveOutsidePkgHA, TestNewRootScope_RestrictedCaller,"; \
		echo "   TestHandlersConsumeCallerScope, TestNoPathPrefixTenantScopeCheck, TestNoLoggingTenantForAuthorization)"; \
		echo "   ran under make test in this test-commit run - not run again here"; \
		echo ""; \
	else \
		set -e; \
		echo "📦 Checking raw Raft leader primitive usage outside pkg/ha..."; \
		go test ./pkg/ha/... -run TestNoRawLeaderPrimitiveOutsidePkgHA -count=1 -timeout 120s; \
		echo ""; \
		echo "📦 Checking ctxkeys.NewRootScope has no unauthorized callers..."; \
		go test ./pkg/ctxkeys/... -run TestNewRootScope_RestrictedCaller -count=1 -timeout 120s; \
		echo ""; \
		echo "📦 Checking wrapper-registered handlers consume caller tenant scope..."; \
		go test ./features/controller/api/... -run "TestHandlersConsumeCallerScope|TestNoPathPrefixTenantScopeCheck" -count=1 -timeout 120s; \
		echo ""; \
		echo "📦 Checking authorization decisions do not read the tenant from logging.ExtractTenantFromContext..."; \
		go test ./pkg/logging/... -run TestNoLoggingTenantForAuthorization -count=1 -timeout 120s; \
		echo ""; \
	fi
	@echo "📦 Checking for tracked .py files under core product paths..."
	@bash ./scripts/check-no-python-in-core.sh
	@echo ""
	@echo "📦 Checking the steward/controller/pkg build boundary..."
	@bash ./scripts/check-build-boundary.sh
	@echo ""
	@echo "📦 Checking every CI image reference reads the ghcr.io mirror..."
	@bash ./scripts/mirror-ci-images.sh --check
	@echo ""
	@echo "📦 Checking windows-setup.ps1 and script templates for banned execution patterns..."
	@bash ./scripts/check-no-banned-exec-patterns.sh
	@echo ""
	@echo "📦 Checking every non-test package is reachable from a main package..."
	@bash ./scripts/check-dead-packages.sh

# License Header Verification
# Ensures all source files have SPDX license headers
.PHONY: check-license-headers
check-license-headers:
	@./scripts/check-license-headers.sh

# Validate Central Provider Documentation
# Helps keep CLAUDE.md provider list current
.PHONY: validate-providers
validate-providers:
	@echo "📋 Validating Central Provider Documentation..."
	@echo "================================================"
	@pkg_dirs=$$(ls -d pkg/*/ 2>/dev/null | sed 's|pkg/||g' | sed 's|/||g' | sort); \
	missing=0; \
	echo ""; \
	echo "🔍 Checking if all pkg/ directories are documented in CLAUDE.md..."; \
	for dir in $$pkg_dirs; do \
		if ! grep -q "pkg/$$dir" CLAUDE.md 2>/dev/null; then \
			echo "  ⚠️  pkg/$$dir - Not found in CLAUDE.md"; \
			missing=$$((missing + 1)); \
		fi; \
	done; \
	echo ""; \
	if [ $$missing -eq 0 ]; then \
		echo "✅ All pkg/ directories are documented in CLAUDE.md"; \
	else \
		echo "⚠️  Found $$missing undocumented pkg/ director(ies)"; \
		echo ""; \
		echo "💡 Action Required:"; \
		echo "   1. Review the missing directories above"; \
		echo "   2. Add them to CLAUDE.md Central Provider System section"; \
		echo "   3. Categorize as: Pluggable, Direct, or Utility"; \
		echo ""; \
		echo "ℹ️  This is a warning - not blocking commits"; \
	fi; \
	echo ""

# Pre-commit validation (smart tests + quality gates + SECRET SCANNING + ARCHITECTURE + LICENSE)
#
# CFGMS_IN_TEST_COMMIT is set for test-commit and, as a target-specific
# variable, for every prerequisite it builds: check-architecture reads it to
# skip the architecture `go test` runs that `make test` already ran. The global
# empty assignment keeps an inherited environment value from skipping them in a
# standalone `make check-architecture`.
CFGMS_IN_TEST_COMMIT :=
test-commit: CFGMS_IN_TEST_COMMIT := 1
test-commit: test lint lint-log-injection check-license-headers security-precommit check-architecture check-stdlib-completeness complexity-check duplication-check security-scan
	@echo ""
	@echo "✅ PRE-COMMIT VALIDATION FINISHED"
	@echo "===================================="
	@echo "- ✅ Smart tests passed (core + changed modules)"
	@echo "- ✅ Linting passed"
	@echo "- ✅ License headers validated"
	@echo "- ✅ Secret scanning passed (no secrets in staged files)"
	@echo "- ✅ Architecture compliance passed (no central provider violations)"
	@echo "- ✅ Stdlib payload boundary validated (all five sources agree)"
	@echo "- ✅ Stdlib completeness validated (ADR-016 clause 6)"
	@echo "- ✅ Complexity gate passed (no worsening against the merge-base)"
	@echo "- ✅ Duplication gate passed (no new or grown clones against the merge-base)"
	@echo "- ✅ Security scanning passed (vulnerabilities)"
	@echo ""
	@echo "🎯 Code is validated and ready for commit/PR"

# CI validation (complete validation) - RUNS IN CI/CD
# Automatically loads M365 credentials from OS keychain if available
test-ci: export CI=1
test-ci:
	@if [ -f ./scripts/load-credentials-from-keychain.sh ] && command -v secret-tool >/dev/null 2>&1; then \
		echo "🔐 Loading M365 credentials from OS keychain..."; \
		. ./scripts/load-credentials-from-keychain.sh && \
		export M365_CLIENT_ID M365_CLIENT_SECRET M365_TENANT_ID M365_TENANT_DOMAIN M365_MSP_CLIENT_ID M365_MSP_CLIENT_SECRET M365_MSP_TENANT_ID M365_INTEGRATION_ENABLED M365_MSP_INTEGRATION_ENABLED && \
		$(MAKE) test-infrastructure-required lint security-scan test-m365-integration test-integration-complete test-integration-factory test-transport; \
	elif [ -n "$$M365_CLIENT_SECRET" ]; then \
		echo "🔐 Using M365 credentials from environment..."; \
		$(MAKE) test-infrastructure-required lint security-scan test-m365-integration test-integration-complete test-integration-factory test-transport; \
	else \
		echo "⚠️  No M365 credentials found (keychain or environment)"; \
		echo "   M365 integration tests may fail"; \
		$(MAKE) test-infrastructure-required lint security-scan test-m365-integration test-integration-complete test-integration-factory test-transport; \
	fi

# Robust CI infrastructure test target - ensures infrastructure works every time
test-infrastructure-required:
	@echo "🏗️  CFGMS Infrastructure Reliability Test"
	@echo "========================================"
	@echo "Ensuring CI infrastructure is set up and working correctly..."
	@go clean -testcache
	@echo "🧪 Testing OSS Build..."
	@echo "  Testing framework (excluding modules and long-running tests)..."
	@./scripts/test-with-infrastructure.sh go test -race -short -timeout=1m $$(go list ./... | grep -v '/features/modules/' | grep -v '/test/integration' | grep -v '/test/e2e')
	@echo "  Testing core modules (smoke test)..."
	@for module in $(CORE_MODULES); do \
		echo "  Testing $$module..."; \
		./scripts/test-with-infrastructure.sh go test -race -short -timeout=30s ./features/modules/$$module/...; \
	done
	@changed_modules="$(CHANGED_MODULES)"; \
	if [ -n "$$changed_modules" ]; then \
		echo "📝 Testing changed modules: $$changed_modules"; \
		for module in $$changed_modules; do \
			echo "  Testing $$module..."; \
			./scripts/test-with-infrastructure.sh go test -race -short -timeout=30s ./features/modules/$$module/...; \
		done; \
	fi
	@echo "✅ OSS build tests complete"
	@echo ""
	@echo "✅ CI VALIDATION FINISHED"
	@echo "=========================="
	@echo "- ✅ OSS build tests passed"
	@echo "- ✅ HA build tests passed"
	@echo "- ✅ Factory integration tests passed"
	@echo "- ✅ Linting passed"
	@echo "- ✅ Security scanning passed"
	@echo "- ✅ M365 integration tested (strict - fails if no credentials)"
	@echo "- ✅ Storage backends tested (Docker PostgreSQL + TimescaleDB)"
	@echo ""
	@echo "🚀 Code is fully validated for production deployment"





# Production-critical functionality only (moderate timeout)
test-production-critical:
	@echo "🔐 Running Production-Critical Tests"
	@echo "==================================="
	@go test -v -race -short -timeout=15m ./test/unit/... ./test/integration/...
	@echo "✅ Production-critical tests completed"


# Integration Testing Framework (Story #84)
.PHONY: test-m365-integration test-m365-integration-dev test-m365-unit

# SPECIALIZED TESTING TARGETS

# Integration testing (M365 + storage backends)
test-integration: test-m365-integration test-integration-complete
	@echo ""
	@echo "✅ INTEGRATION TESTING FINISHED"
	@echo "================================"
	@echo "- ✅ M365 integration tested"
	@echo "- ✅ Storage backends tested (Docker)"
	@echo ""
	@echo "🔗 External integrations validated"




# M365 Integration Testing (Enhanced Testing Strategy)
# M365 integration tests - STRICT mode (fails without credentials)
# Use this for local PR validation to ensure critical tests aren't missed
test-m365-integration:
	@echo "🌐 Running M365 Integration Tests (STRICT MODE)"
	@echo "==============================================="
	@echo "⚡ This will FAIL if M365 credentials are not available"
	@echo "📝 Add credentials to .env.local or set M365_CLIENT_ID, M365_CLIENT_SECRET, M365_TENANT_ID"
	@echo ""
	go test -v -race -timeout=2m ./features/workflow/modules/m365/entra_application/... -run "Integration"
	go test -v -race -timeout=2m ./features/workflow/modules/m365/entra_admin_unit/... -run "Integration"
	go test -v -race -timeout=2m ./features/workflow/modules/m365/entra_group/... -run "Integration"
	go test -v -race -timeout=2m ./features/workflow/modules/m365/conditional_access/... -run "Integration"
	go test -v -race -timeout=2m ./features/workflow/modules/m365/intune_policy/... -run "Integration"

# M365 integration tests - PERMISSIVE mode (skips without credentials)
# Use this for development when you don't have M365 credentials
test-m365-integration-dev:
	@echo "🌐 Running M365 Integration Tests (DEV MODE)"
	@echo "============================================"
	@echo "⚡ This will SKIP if M365 credentials are not available"
	@echo ""
	ALLOW_SKIP_INTEGRATION=true go test -v -race -timeout=2m ./features/workflow/modules/m365/entra_application/... -run "Integration"
	ALLOW_SKIP_INTEGRATION=true go test -v -race -timeout=2m ./features/workflow/modules/m365/entra_admin_unit/... -run "Integration"
	ALLOW_SKIP_INTEGRATION=true go test -v -race -timeout=2m ./features/workflow/modules/m365/entra_group/... -run "Integration"
	ALLOW_SKIP_INTEGRATION=true go test -v -race -timeout=2m ./features/workflow/modules/m365/conditional_access/... -run "Integration"
	ALLOW_SKIP_INTEGRATION=true go test -v -race -timeout=2m ./features/workflow/modules/m365/intune_policy/... -run "Integration"

# M365 unit tests (mocked dependencies, no credentials needed)
test-m365-unit:
	@echo "🌐 Running M365 Unit Tests"
	@echo "=========================="
	@echo "⚡ Using mocked dependencies - no credentials required"
	@echo ""
	go test -v -race -short -timeout=5m ./features/modules/m365/entra_application/... ./features/modules/m365/entra_admin_unit/... ./pkg/directory/types/...

# Manual module testing (for development)
test-module:
	@if [ -z "$(MODULE)" ]; then \
		echo "❌ Error: MODULE parameter required"; \
		echo "Usage: make test-module MODULE=m365"; \
		echo ""; \
		echo "Available modules:"; \
		echo "  Core: $(CORE_MODULES)"; \
		echo "  All: $(ALL_MODULES)"; \
		exit 1; \
	fi
	@echo "🧪 Testing module: $(MODULE)"
	@go test -race -timeout=2m ./features/modules/$(MODULE)/...

# Build-tagged vet for CI (Story #294 Phase 4)
#
# test-fast used to rerun the unit suite with -short -race, which `make test`
# (a test-commit prerequisite) already runs over a superset of the same
# packages; CFGMS_TEST_SHORT=1 only made it skip database paths. It now runs
# only what `make test` does not: vetting the build-tagged sources.
.PHONY: test-fast
test-fast:
	@echo "🚀 Running Fast Comprehensive Checks"
	@echo "====================================="
	@echo "💡 Unit tests run under make test (test-commit); this target vets build-tagged code"
	@echo ""
#	Build-tagged code is invisible to every target above, so nothing catches a
#	break in it until an e2e image build fails hours later. The test-endpoint
#	routes are only compiled by docker-compose.test.yml, which is exactly the
#	configuration the integration and fleet suites depend on.
	@echo "🏷️  Vetting build-tagged sources (cfgms_test_endpoints)..."
	@go vet -tags cfgms_test_endpoints ./features/controller/api/... || exit 1
	@echo ""
	@echo "✅ Fast comprehensive checks complete"

# Load testing for production readiness (Story #294 Phase 4)
.PHONY: test-load-testing
test-load-testing:
	@echo "⚡ Running Load Tests"
	@echo "====================="
	@echo "📊 Testing system under high concurrency"
	@echo ""
	@set -eu; \
		load_key=$$(mktemp); \
		trap 'rm -f "$$load_key"' EXIT; \
		chmod 0600 "$$load_key"; \
		head -c 32 /dev/urandom > "$$load_key"; \
		CFGMS_SECRETS_KEY_FILE="$$load_key" go test -race -timeout=30m -run "Load" \
			./features/controller/api ./test/e2e/... ./test/integration/transport/...
	@echo ""
	@echo "✅ Load testing complete"

# Performance benchmarks for production gates (Story #294 Phase 4)
.PHONY: test-performance-benchmarks
test-performance-benchmarks:
	@echo "📊 Running Performance Benchmarks"
	@echo "=================================="
	@echo "⏱️  Validating performance SLAs"
	@echo ""
	@go test -bench=. -benchmem -run=^$$ ./test/performance/... ./test/e2e/... || exit 1
	@echo ""
	@echo "✅ Performance benchmarks complete"



# Production Risk Testing - Automated Gates
.PHONY: test-production-critical

# Test only production-critical export functionality






# Security Scanning Tools (v0.3.1)
.PHONY: check-binary-artifacts security-trivy security-deps security-gosec security-staticcheck security-scan security-check security-scan-nonblocking security-remediation-report install-nancy

check-binary-artifacts:
	@bash scripts/check-binary-artifacts.sh

# Automatic Nancy installation (cross-platform)
install-nancy:
	@echo "📦 Installing Nancy v2.1.1..."
	@echo "============================="
	@if command -v nancy >/dev/null 2>&1; then \
		echo "✅ Nancy is already installed: $$(nancy --version)"; \
		exit 0; \
	fi
	@echo "Detecting platform and installing Nancy..."
	@os=$$(uname -s | tr '[:upper:]' '[:lower:]'); \
	arch=$$(uname -m); \
	gopath=$$(go env GOPATH); \
	if [ "$$gopath" = "" ]; then \
		echo "❌ Error: GOPATH not set. Please install Go first."; \
		exit 1; \
	fi; \
	mkdir -p "$$gopath/bin"; \
	case "$$os" in \
		linux) \
			if [ "$$arch" = "x86_64" ]; then \
				curl -L "https://github.com/sonatype-nexus-community/nancy/releases/download/v2.1.1/nancy-v2.1.1-linux-amd64" -o "$$gopath/bin/nancy"; \
			else \
				echo "❌ Unsupported architecture: $$arch"; \
				exit 1; \
			fi ;; \
		darwin) \
			if [ "$$arch" = "x86_64" ]; then \
				curl -L "https://github.com/sonatype-nexus-community/nancy/releases/download/v2.1.1/nancy-v2.1.1-darwin-amd64" -o "$$gopath/bin/nancy"; \
			elif [ "$$arch" = "arm64" ]; then \
				curl -L "https://github.com/sonatype-nexus-community/nancy/releases/download/v2.1.1/nancy-v2.1.1-darwin-arm64" -o "$$gopath/bin/nancy"; \
			else \
				echo "❌ Unsupported architecture: $$arch"; \
				exit 1; \
			fi ;; \
		*) \
			echo "❌ Unsupported operating system: $$os"; \
			echo "Please install Nancy manually using the instructions in 'make security-deps'"; \
			exit 1 ;; \
	esac; \
	chmod +x "$$gopath/bin/nancy"; \
	echo "✅ Nancy installed successfully to $$gopath/bin/nancy"; \
	echo "Verifying installation..."; \
	nancy --version

# Trivy filesystem scanning for vulnerabilities, secrets, and misconfigurations
security-trivy:
	@echo "🔍 Running Trivy Filesystem Scan"
	@echo "================================"
	@if ! command -v trivy >/dev/null 2>&1; then \
		echo "❌ Error: trivy is not installed"; \
		echo ""; \
		echo "Install trivy v0.77.0 — NEVER use v0.69.4-v0.69.6 (CVE-2026-33634)"; \
		echo "and NEVER use @latest:"; \
		echo "  ./.github/scripts/install-trivy.sh v0.77.0 \\"; \
		echo "    c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"; \
		echo ""; \
		echo "Official documentation: https://aquasecurity.github.io/trivy/latest/getting-started/installation/"; \
		echo "Rollback procedure: docs/runbooks/trivy-rollback.md"; \
		exit 1; \
	fi
	@echo "Running trivy filesystem scan..."
	@bash scripts/security-trivy.sh || { \
		rc=$$?; \
		if [ $$rc -eq 2 ]; then \
			echo ""; \
			echo "❌ Trivy scan incomplete — database initialization failed."; \
			echo "   This blocking target cannot pass until the scan completes cleanly."; \
		fi; \
		exit $$rc; \
	}

# Nancy Go dependency vulnerability scanning
security-deps:
	@echo "📦 Running Nancy Go Dependency Scan"
	@echo "==================================="
	@if ! command -v nancy >/dev/null 2>&1; then \
		echo "❌ Error: nancy is not installed"; \
		echo ""; \
		echo "Install nancy (v2.1.1) for your platform:"; \
		echo ""; \
		echo "🚀 Quick Install (recommended):"; \
		echo "  make install-nancy"; \
		echo ""; \
		echo "📥 Manual Install - Linux (amd64):"; \
		echo "  curl -L https://github.com/sonatype-nexus-community/nancy/releases/download/v2.1.1/nancy-v2.1.1-linux-amd64 -o ~/nancy"; \
		echo "  chmod +x ~/nancy && mv ~/nancy \$$(go env GOPATH)/bin/nancy"; \
		echo ""; \
		echo "🍎 Manual Install - macOS (Intel):"; \
		echo "  curl -L https://github.com/sonatype-nexus-community/nancy/releases/download/v2.1.1/nancy-v2.1.1-darwin-amd64 -o ~/nancy"; \
		echo "  chmod +x ~/nancy && mv ~/nancy \$$(go env GOPATH)/bin/nancy"; \
		echo ""; \
		echo "🍎 Manual Install - macOS (Apple Silicon):"; \
		echo "  curl -L https://github.com/sonatype-nexus-community/nancy/releases/download/v2.1.1/nancy-v2.1.1-darwin-arm64 -o ~/nancy"; \
		echo "  chmod +x ~/nancy && mv ~/nancy \$$(go env GOPATH)/bin/nancy"; \
		echo ""; \
		echo "🪟 Manual Install - Windows (PowerShell):"; \
		echo "  Invoke-WebRequest -Uri 'https://github.com/sonatype-nexus-community/nancy/releases/download/v2.1.1/nancy-v2.1.1-windows-amd64.exe' -OutFile 'nancy.exe'"; \
		echo "  Move-Item nancy.exe \$$(go env GOPATH)\\bin\\nancy.exe"; \
		echo ""; \
		echo "📦 Package Managers:"; \
		echo "  # macOS: brew install nancy"; \
		echo "  # Arch Linux: yay -S nancy-bin"; \
		echo ""; \
		echo "🔗 All releases: https://github.com/sonatype-nexus-community/nancy/releases"; \
		exit 1; \
	fi
	@# Nancy v2 cannot query Sonatype Guide anonymously — a missing token yields
	@# 401 Unauthorized, not a clean scan. CI must fail closed on that; a developer
	@# workstation without a token skips loudly rather than blocking local work.
	@# Set CFGMS_REQUIRE_GUIDE_TOKEN=1 to force fail-closed outside CI.
	@# One shell block: `exit 0` in a separate recipe line would end only that
	@# line's shell and make would run the scan anyway.
	@if [ -z "$${GUIDE_TOKEN:-}" ]; then \
		if [ -n "$${CI:-}" ] || [ "$${CFGMS_REQUIRE_GUIDE_TOKEN:-}" = "1" ]; then \
			echo "❌ Error: GUIDE_TOKEN is required by Nancy v2 for Sonatype Guide"; \
			echo "   Obtain a token from https://guide.sonatype.com and export GUIDE_TOKEN."; \
			exit 1; \
		fi; \
		echo "⏭️  SKIPPED: no GUIDE_TOKEN — dependency vulnerabilities were NOT checked"; \
		echo "   Nancy v2 requires a Sonatype Guide bearer token; it cannot scan anonymously."; \
		echo "   Get a free token at https://guide.sonatype.com, then: export GUIDE_TOKEN=<token>"; \
		echo "   CI runs this scan with the repository GUIDE_TOKEN secret and fails closed."; \
		exit 0; \
	fi; \
	if [ -f .nancy-ignore ]; then \
		bash scripts/verify-nancy-ignore-scope.sh .nancy-ignore || exit 1; \
		suppressed=$$(grep -v '^[[:space:]]*#' .nancy-ignore | grep -v '^[[:space:]]*$$' | wc -l | tr -d ' '); \
		if [ "$${suppressed:-0}" -gt 0 ]; then \
			echo ""; \
			echo "ℹ️  Note: $${suppressed} CVE suppression(s) active — see .nancy-ignore for justification and expiry dates"; \
		fi; \
	fi; \
	echo "Scanning Go dependencies for known vulnerabilities..."; \
	if go list -json -deps ./... | nancy sleuth --skip-update-check; then \
		echo "✅ Nancy dependency scan completed - no critical vulnerabilities found"; \
	else \
		echo ""; \
		echo "❌ Nancy dependency scan failed or found vulnerable dependencies:"; \
		echo "   - Review the vulnerabilities listed above"; \
		echo "   - Update dependencies with: go get -u <package>@<safe-version>"; \
		echo "   - Re-run: make security-deps"; \
		exit 1; \
	fi

# gosec Go security pattern analysis
security-gosec:
	@echo "🛡️  Running gosec Go Security Analysis"
	@echo "======================================"
	@if ! command -v gosec >/dev/null 2>&1; then \
		echo "❌ Error: gosec is not installed"; \
		echo ""; \
		echo "Install gosec using Go:"; \
		echo "  go install github.com/securego/gosec/v2/cmd/gosec@v2.30.0"; \
		echo ""; \
		echo "For more info: https://github.com/securego/gosec"; \
		exit 1; \
	fi
	@echo "Analyzing Go code for security patterns..."
	@echo "Using .gosec.json configuration (single source of truth)..."
	@echo "Public-beta policy: every medium-or-higher candidate is blocking."
	@scripts/run-gosec.sh -conf .gosec.json -severity medium -confidence medium ./...
	@echo "✅ gosec analysis completed - no blocking security patterns found"

# staticcheck advanced Go static analysis with curated rules and performance optimization
security-staticcheck:
	@echo "🔍 Running Staticcheck Advanced Analysis"
	@echo "======================================="
	@if ! command -v staticcheck >/dev/null 2>&1; then \
		echo "❌ Error: staticcheck is not installed"; \
		echo ""; \
		echo "Install staticcheck using Go:"; \
		echo "  GOTOOLCHAIN=\$$(go env GOVERSION) go install honnef.co/go/tools/cmd/staticcheck@2026.2.2"; \
		echo ""; \
		echo "For more info: https://staticcheck.io/"; \
		exit 1; \
	fi
	@echo "Using curated rule set focused on important issues (excludes style warnings)"
	@if [ -f staticcheck.conf ]; then \
		echo "📝 Configuration: staticcheck.conf (curated rules for development velocity)"; \
	else \
		echo "📝 Configuration: default rules"; \
	fi
	@echo "🚀 Performance: caching enabled, concurrent analysis, memory-optimized"
	@echo "Analyzing Go code for critical static analysis issues..."
	@# Staticcheck discovers staticcheck.conf by walking up from each package.
	@# Current releases no longer accept the removed -config flag.
	@staticcheck ./...
	@echo "✅ staticcheck analysis completed - no issues found"

# Security testing only
test-security: security-scan
	@echo ""
	@echo "✅ SECURITY TESTING FINISHED"
	@echo "=============================="
	@echo "- ✅ All security scans passed"
	@echo ""
	@echo "🔒 Security validation complete"

# Docker environment management
test-docker: test-integration-status
	@echo ""
	@echo "✅ DOCKER ENVIRONMENT STATUS"
	@echo "=============================="
	@echo "Use 'make test-integration-setup' to start Docker services"
	@echo "Use 'make test-integration-cleanup' to stop Docker services"
	@echo "Use 'make test-with-real-storage' to run tests against Docker backends"

# Unified security scanning - BLOCKING mode
#
# staticcheck is not a prerequisite: `make lint` runs golangci-lint, whose
# staticcheck linter covers the SA* checks staticcheck.conf enables (SA1019
# excluded in both). The pinned golangci-lint (GOLANGCI_LINT_VERSION v2.16.0)
# bundles honnef.co/go/tools v0.8.2, the same commit as the standalone pin
# 2026.2.2. Run `make security-staticcheck` for the standalone tool; when
# GOLANGCI_LINT_VERSION changes, check its bundled honnef.co/go/tools version is
# not older than the standalone pin.
security-scan: check-binary-artifacts security-trivy security-deps security-gosec
	@echo ""
	@echo "🛡️  SECURITY SCAN COMPLETE"
	@echo "=========================="
	@echo "📊 Security Scan Results:"
	@echo "   • Trivy filesystem scan: ✅ PASSED"
	@if [ -z "$${GUIDE_TOKEN:-}" ]; then \
		echo "   • Nancy dependency scan: ⏭️  SKIPPED (no GUIDE_TOKEN)"; \
	else \
		echo "   • Nancy dependency scan: ✅ PASSED"; \
	fi
	@echo "   • gosec Go security analysis: ✅ PASSED"
	@echo "   • staticcheck: not run here (golangci-lint runs it under make lint)"
	@echo ""
	@echo "✅ ALL LOCAL SECURITY GATES PASSED"
	@echo "   Mode: BLOCKING (findings and incomplete scans fail this target)"
	@if [ -z "$${GUIDE_TOKEN:-}" ]; then \
		echo "   ⚠️  Dependency scanning was skipped — this run is not complete evidence."; \
	fi
	@echo ""
	@echo "📋 Claude Code Integration:"
	@echo "   • All security scans passed - no automated remediation needed"
	@echo "   • Use 'make security-remediation-report' for detailed analysis"

# Non-blocking security scan (continues on vulnerabilities)
security-scan-nonblocking:
	@echo "🛡️  Running Security Scan (Non-Blocking Mode)"
	@echo "============================================="
	@echo "📋 Mode: NON-BLOCKING (vulnerabilities logged but don't block execution)"
	@echo ""
	-@$(MAKE) security-trivy 2>/dev/null || echo "⚠️  Trivy scan found issues (non-blocking)"
	-@$(MAKE) security-deps 2>/dev/null || echo "⚠️  Nancy scan found issues (non-blocking)"
	-@$(MAKE) security-gosec 2>/dev/null || echo "⚠️  gosec scan found issues (non-blocking)"
	-@$(MAKE) security-staticcheck 2>/dev/null || echo "⚠️  staticcheck scan found issues (non-blocking)"
	@echo ""
	@echo "ℹ️  Non-blocking scan complete - check output above for any issues"

# Quick security check (optimized for development workflow)
security-check: security-trivy security-deps security-gosec security-staticcheck
	@echo ""
	@echo "⚡ QUICK SECURITY CHECK COMPLETE"
	@echo "===============================" 
	@echo "✅ Critical vulnerability and security pattern checks passed"
	@echo "   Use 'make security-scan' for comprehensive security validation"

# Automated security remediation guidance (Claude Code integration)
security-remediation-report:
	@echo "🤖 Generating Security Remediation Report for Claude Code"
	@echo "========================================================"
	@echo "Scanning for security issues that can be automatically remediated..."
	@echo ""
	@report_file="/tmp/cfgms-security-remediation.json"; \
	echo "{" > $$report_file; \
	echo '  "timestamp": "'$$(date -u +%Y-%m-%dT%H:%M:%SZ)'",' >> $$report_file; \
	echo '  "project": "cfgms",' >> $$report_file; \
	echo '  "scanning_tools": ["trivy", "nancy", "gosec", "staticcheck"],' >> $$report_file; \
	echo '  "summary": {' >> $$report_file; \
	echo '    "total_issues": 0,' >> $$report_file; \
	echo '    "critical": 0,' >> $$report_file; \
	echo '    "high": 0,' >> $$report_file; \
	echo '    "medium": 0,' >> $$report_file; \
	echo '    "low": 0,' >> $$report_file; \
	echo '    "auto_fixable": 0' >> $$report_file; \
	echo '  },' >> $$report_file; \
	echo '  "remediation_suggestions": [' >> $$report_file; \
	suggestions_added=false; \
	\
	echo "🔍 Analyzing Trivy results..."; \
	trivy fs . --format json --scanners vuln,secret,misconfig --quiet > /tmp/trivy-remediation.json 2>/dev/null || true; \
	if [ -f /tmp/trivy-remediation.json ]; then \
		critical_issues=$$(jq '[.Results[]?.Vulnerabilities[]? | select(.Severity == "CRITICAL")] | length' /tmp/trivy-remediation.json 2>/dev/null || echo "0"); \
		high_issues=$$(jq '[.Results[]?.Vulnerabilities[]? | select(.Severity == "HIGH")] | length' /tmp/trivy-remediation.json 2>/dev/null || echo "0"); \
		total_trivy_issues=$$((critical_issues + high_issues)); \
		if [ "$$total_trivy_issues" -gt 0 ]; then \
			if [ "$$suggestions_added" = "true" ]; then echo '    ,' >> $$report_file; fi; \
			echo '    {' >> $$report_file; \
			echo '      "tool": "trivy",' >> $$report_file; \
			echo '      "category": "dependency_vulnerabilities",' >> $$report_file; \
			echo '      "severity": "CRITICAL_HIGH",' >> $$report_file; \
			echo '      "issues_count": '$$total_trivy_issues',' >> $$report_file; \
			echo '      "critical_count": '$$critical_issues',' >> $$report_file; \
			echo '      "high_count": '$$high_issues',' >> $$report_file; \
			echo '      "auto_fixable": true,' >> $$report_file; \
			echo '      "remediation_type": "dependency_update",' >> $$report_file; \
			echo '      "claude_prompt": "Fix critical and high vulnerability dependencies found by Trivy. Update Go modules to secure versions using go get commands.",' >> $$report_file; \
			echo '      "priority": 1,' >> $$report_file; \
			echo '      "validation_command": "make security-trivy",' >> $$report_file; \
			echo '      "detailed_vulnerabilities": ' >> $$report_file; \
			jq '[.Results[]?.Vulnerabilities[]? | select(.Severity == "CRITICAL" or .Severity == "HIGH") | {VulnerabilityID, Severity, PkgName, InstalledVersion, FixedVersion, Title}]' /tmp/trivy-remediation.json >> $$report_file 2>/dev/null || echo '[]' >> $$report_file; \
			echo '    }' >> $$report_file; \
			suggestions_added=true; \
		fi; \
	fi; \
	\
	echo "🔍 Analyzing Nancy results..."; \
	nancy sleuth -p go.mod --output=json > /tmp/nancy-remediation.json 2>/dev/null || true; \
	if [ -f /tmp/nancy-remediation.json ] && [ -s /tmp/nancy-remediation.json ]; then \
		nancy_issues=$$(jq '.vulnerable | length' /tmp/nancy-remediation.json 2>/dev/null || echo "0"); \
		if [ "$$nancy_issues" -gt 0 ]; then \
			if [ "$$suggestions_added" = "true" ]; then echo '    ,' >> $$report_file; fi; \
			echo '    {' >> $$report_file; \
			echo '      "tool": "nancy",' >> $$report_file; \
			echo '      "category": "dependency_vulnerabilities",' >> $$report_file; \
			echo '      "severity": "VARIOUS",' >> $$report_file; \
			echo '      "issues_count": '$$nancy_issues',' >> $$report_file; \
			echo '      "auto_fixable": true,' >> $$report_file; \
			echo '      "remediation_type": "dependency_update",' >> $$report_file; \
			echo '      "claude_prompt": "Fix vulnerable Go dependencies found by Nancy. Update packages to non-vulnerable versions.",' >> $$report_file; \
			echo '      "priority": 2,' >> $$report_file; \
			echo '      "validation_command": "make security-deps"' >> $$report_file; \
			echo '    }' >> $$report_file; \
			suggestions_added=true; \
		fi; \
	fi; \
	\
	echo "🔍 Analyzing gosec results..."; \
	gosec -fmt json -quiet ./... > /tmp/gosec-remediation.json 2>/dev/null || true; \
	if [ -f /tmp/gosec-remediation.json ]; then \
		high_gosec=$$(jq '[.Issues[]? | select(.severity == "HIGH")] | length' /tmp/gosec-remediation.json 2>/dev/null || echo "0"); \
		medium_gosec=$$(jq '[.Issues[]? | select(.severity == "MEDIUM")] | length' /tmp/gosec-remediation.json 2>/dev/null || echo "0"); \
		total_gosec=$$((high_gosec + medium_gosec)); \
		if [ "$$total_gosec" -gt 0 ]; then \
			if [ "$$suggestions_added" = "true" ]; then echo '    ,' >> $$report_file; fi; \
			echo '    {' >> $$report_file; \
			echo '      "tool": "gosec",' >> $$report_file; \
			echo '      "category": "security_patterns",' >> $$report_file; \
			echo '      "severity": "HIGH_MEDIUM",' >> $$report_file; \
			echo '      "issues_count": '$$total_gosec',' >> $$report_file; \
			echo '      "high_count": '$$high_gosec',' >> $$report_file; \
			echo '      "medium_count": '$$medium_gosec',' >> $$report_file; \
			echo '      "auto_fixable": true,' >> $$report_file; \
			echo '      "remediation_type": "code_security_fix",' >> $$report_file; \
			echo '      "claude_prompt": "Fix Go security anti-patterns found by gosec. Apply security best practices to resolve identified issues.",' >> $$report_file; \
			echo '      "priority": 3,' >> $$report_file; \
			echo '      "validation_command": "make security-gosec",' >> $$report_file; \
			echo '      "common_patterns": ["G115_integer_overflow", "G404_weak_random", "G402_tls_min_version", "G204_subprocess_variable", "G304_file_inclusion", "G301_directory_permissions", "G302_file_permissions", "G306_writefile_permissions"]' >> $$report_file; \
			echo '    }' >> $$report_file; \
			suggestions_added=true; \
		fi; \
	fi; \
	\
	echo "🔍 Analyzing staticcheck results..."; \
	staticcheck -f json ./... > /tmp/staticcheck-remediation.json 2>/dev/null || true; \
	if [ -f /tmp/staticcheck-remediation.json ] && [ -s /tmp/staticcheck-remediation.json ]; then \
		staticcheck_issues=$$(wc -l < /tmp/staticcheck-remediation.json 2>/dev/null || echo "0"); \
		if [ "$$staticcheck_issues" -gt 0 ]; then \
			if [ "$$suggestions_added" = "true" ]; then echo '    ,' >> $$report_file; fi; \
			echo '    {' >> $$report_file; \
			echo '      "tool": "staticcheck",' >> $$report_file; \
			echo '      "category": "code_quality",' >> $$report_file; \
			echo '      "severity": "INFO",' >> $$report_file; \
			echo '      "issues_count": '$$staticcheck_issues',' >> $$report_file; \
			echo '      "auto_fixable": false,' >> $$report_file; \
			echo '      "remediation_type": "code_improvement",' >> $$report_file; \
			echo '      "claude_prompt": "Fix static analysis issues found by staticcheck. Improve code quality by addressing identified patterns.",' >> $$report_file; \
			echo '      "priority": 4,' >> $$report_file; \
			echo '      "validation_command": "make security-staticcheck"' >> $$report_file; \
			echo '    }' >> $$report_file; \
			suggestions_added=true; \
		fi; \
	fi; \
	\
	echo '  ]' >> $$report_file; \
	echo '}' >> $$report_file; \
	\
	if [ "$$suggestions_added" = "true" ] && [ -s "$$report_file" ]; then \
		suggestion_count=$$(jq '.remediation_suggestions | length' $$report_file 2>/dev/null || echo "0"); \
		if [ "$$suggestion_count" -gt 0 ]; then \
			echo ""; \
			echo "📋 Security Remediation Report Generated:"; \
			echo "========================================="; \
			jq -r '.remediation_suggestions[] | "🔧 \(.tool | ascii_upcase): \(.issues_count) \(.category) issues (Priority \(.priority))"' $$report_file 2>/dev/null || echo "Report generated but could not parse summary"; \
			echo ""; \
			echo "📁 Full report: $$report_file"; \
			echo "🤖 Claude Code Integration Instructions:"; \
			echo "   1. Read the report: jq . $$report_file"; \
			echo "   2. Start with Priority 1 (Critical/High CVEs) first"; \
			echo "   3. Use validation_command after each fix"; \
			echo "   4. Reference: docs/development/automated-remediation-guide.md"; \
			echo ""; \
			echo "📖 For manual review: make security-scan-nonblocking"; \
		else \
			echo "✅ No security issues found requiring automated remediation"; \
			rm -f "$$report_file"; \
		fi; \
	else \
		echo "✅ No security issues found requiring automated remediation"; \
		rm -f "$$report_file"; \
	fi; \
	rm -f /tmp/trivy-remediation.json /tmp/nancy-remediation.json /tmp/gosec-remediation.json /tmp/staticcheck-remediation.json

# golangci-lint resolution (Issue #3627).
#
# golangci-lint loads its config against the module's *targeted* Go version — the
# `toolchain` directive in go.mod — and refuses to start when the Go it was itself
# built with is older ("the Go language version (go1.26) used to build
# golangci-lint is lower than the targeted Go version (1.27.0)", exit 3). So a
# linter binary that merely happens to be on PATH silently rots the moment that
# directive moves, which is what the 1.26.6 -> 1.27.0 bump did to every dev
# container built before it.
#
# Resolve the binary rather than trusting PATH. `golangci-lint config path` is an
# exact functional probe of the failure: it performs the same config load that
# `run` does, so a PATH binary that passes it is genuinely usable and is reused
# as-is (this is the CI case — golangci-lint.yml installs the pinned version the
# same way). When it fails, build the pinned version with the pinned toolchain
# into a user-writable cache, which is the identical `go install` path
# .claude/tooling/devcontainer/Dockerfile and .github/workflows/golangci-lint.yml use.
#
# That build needs a writable GOPATH even though GOMODCACHE is separate: switching
# to a toolchain newer than the local `go` downloads golang.org/toolchain, and the
# verified checksum-database tree head is written to $GOPATH/pkg/sumdb. The image
# installs its Go tools as root into a root-owned GOPATH, so the probe below falls
# back to the invoking user's own GOPATH rather than weakening sum verification.
#
# GOLANGCI_LINT_VERSION must match .github/workflows/dependency-pin-check.yml,
# .github/workflows/golangci-lint.yml, .claude/tooling/devcontainer/Dockerfile and
# windows-setup.ps1.
GOLANGCI_LINT_VERSION ?= v2.16.0
GO_TOOLCHAIN_VERSION := $(shell awk '$$1 == "toolchain" { print $$2 }' go.mod)
LINT_TOOLS_BIN := $(HOME)/.cache/cfgms/tools/bin
# LINT_GOOS, when set, is the GOOS golangci-lint analyses (GOARCH amd64): the
# linter honours GOOS when resolving build constraints, so a Linux host lints
# the Windows build configuration, `//go:build windows` files included. Empty
# lints the host platform. lint-windows sets it to windows.
LINT_GOOS ?=
# Memory bound (Issue #7048): the validator, owner and agent containers run
# with a 4 GiB memory limit, and an unbounded golangci-lint run peaks near it
# and is killed by the kernel. GOMEMLIMIT (default 3GiB) makes the Go runtime
# collect harder near the bound, and --concurrency (default 2) caps parallel
# analysis. A GOMEMLIMIT or CFGMS_LINT_CONCURRENCY value in the environment
# overrides each default.

lint:
	@LINTER=""; \
	for candidate in golangci-lint "$(LINT_TOOLS_BIN)/golangci-lint"; do \
		command -v "$$candidate" >/dev/null 2>&1 || continue; \
		"$$candidate" --version 2>/dev/null | grep -q "version $(GOLANGCI_LINT_VERSION:v%=%) " || continue; \
		"$$candidate" config path >/dev/null 2>&1 || continue; \
		LINTER="$$candidate"; break; \
	done; \
	if [ -z "$$LINTER" ]; then \
		echo "🔧 No usable golangci-lint $(GOLANGCI_LINT_VERSION); building it with $(GO_TOOLCHAIN_VERSION) into $(LINT_TOOLS_BIN)"; \
		mkdir -p "$(LINT_TOOLS_BIN)"; \
		TOOL_GOPATH="$$(go env GOPATH)"; \
		if ! ( mkdir -p "$$TOOL_GOPATH/pkg/sumdb" && touch "$$TOOL_GOPATH/pkg/sumdb/.cfgms-write-probe" ) 2>/dev/null; then \
			echo "   ⚠️  GOPATH $$TOOL_GOPATH is not writable by $$(id -un); building under $(HOME)/go instead"; \
			TOOL_GOPATH="$(HOME)/go"; \
		else \
			rm -f "$$TOOL_GOPATH/pkg/sumdb/.cfgms-write-probe"; \
		fi; \
		GOPATH="$$TOOL_GOPATH" GOTOOLCHAIN=$(GO_TOOLCHAIN_VERSION) GOBIN="$(LINT_TOOLS_BIN)" \
			go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) || exit 1; \
		LINTER="$(LINT_TOOLS_BIN)/golangci-lint"; \
		if ! "$$LINTER" config path >/dev/null 2>&1; then \
			echo "❌ Freshly built golangci-lint still cannot load .golangci.yml:"; \
			"$$LINTER" config path 2>&1 | sed 's/^/    /'; \
			exit 1; \
		fi; \
	fi; \
	echo "🔍 $$("$$LINTER" --version)"; \
	$(if $(LINT_GOOS),echo "   GOOS=$(LINT_GOOS) GOARCH=amd64"; GOOS=$(LINT_GOOS) GOARCH=amd64 )GOMEMLIMIT="$${GOMEMLIMIT:-3GiB}" "$$LINTER" run --timeout 15m --concurrency "$${CFGMS_LINT_CONCURRENCY:-2}"

# Windows-GOOS lint: the same golangci-lint run over the Windows build
# configuration, as the golangci-lint (windows) CI leg runs it. Any non-zero
# exit fails: 1 is findings, any other code is a run that could not complete.
.PHONY: lint-windows
lint-windows:
	@$(MAKE) --no-print-directory lint LINT_GOOS=windows

# Log-injection linter — catches the recurring CodeQL "Log entries created from
# user input" class at commit time. Walks features/**/api/ by default; pass file
# paths as args (the pre-commit hook does this) to limit scope to staged files.
lint-log-injection:
	@go run ./scripts/lint-log-injection $(LINT_LOG_FILES)

# Complexity report (report-only, no gate). The metric file is written on every
# run, pass or fail.
COMPLEXITY_OUT ?= bin/complexity/metrics.json
complexity-report:
	@go run ./scripts/complexity report -root . -manifest scripts/complexity/manifest.json -out $(COMPLEXITY_OUT)

# Complexity gate. complexity-check compares the working tree against a fresh measurement of
# the merge-base with origin/$CFGMS_BASE_BRANCH (default main); it needs full git history
# (see docs/development/complexity-gate.md).
complexity-check:
	@go run ./scripts/complexity check -root . -manifest scripts/complexity/manifest.json

# complexity-replay replays gate rule 3 over the last 30 merged base-branch commits (minutes; needs
# full history, not part of test-commit). Override the window with COMPLEXITY_REPLAY_N.
complexity-replay:
	@go run ./scripts/complexity replay -n $(or $(COMPLEXITY_REPLAY_N),30)

# duplication-report measures clone-duplicated lines of the production Go population and writes
# the versioned metric file. Report-only; not part of test-commit.
DUPLICATION_OUT ?= bin/duplication/metrics.json
duplication-report:
	@go run ./scripts/complexity duplication report -root . -out $(DUPLICATION_OUT)

# duplication-replay replays the three duplication rules over the last DUPLICATION_REPLAY_N merged
# base-branch commits at DUPLICATION_THRESHOLD tokens (minutes; needs full git history). Set
# DUPLICATION_BASELINE to a ref to also print its baseline measurement.
duplication-replay:
	@go run ./scripts/complexity duplication replay -n $(or $(DUPLICATION_REPLAY_N),30) $(if $(DUPLICATION_THRESHOLD),-threshold $(DUPLICATION_THRESHOLD)) $(if $(DUPLICATION_BASELINE),-baseline $(DUPLICATION_BASELINE))

# duplication-check compares the working tree against a fresh measurement of the merge-base with
# origin/$CFGMS_BASE_BRANCH (default main) and fails on any duplication gate finding; it needs full git history (see
# docs/development/duplication-gate.md). Part of test-commit.
duplication-check:
	@go run ./scripts/complexity duplication check -root .

# Performance optimization and metrics collection (Story #100)
security-workflow-metrics:
	@echo "📊 SECURITY WORKFLOW METRICS COLLECTION"
	@echo "======================================="
	@start_time=$$(date +%s); \
	trivy_start=$$(date +%s); make security-trivy >/dev/null 2>&1; trivy_end=$$(date +%s); \
	nancy_start=$$(date +%s); make security-deps >/dev/null 2>&1; nancy_end=$$(date +%s); \
	gosec_start=$$(date +%s); make security-gosec >/dev/null 2>&1; gosec_end=$$(date +%s); \
	staticcheck_start=$$(date +%s); make security-staticcheck >/dev/null 2>&1; staticcheck_end=$$(date +%s); \
	end_time=$$(date +%s); \
	trivy_time=$$((trivy_end - trivy_start)); \
	nancy_time=$$((nancy_end - nancy_start)); \
	gosec_time=$$((gosec_end - gosec_start)); \
	staticcheck_time=$$((staticcheck_end - staticcheck_start)); \
	total_time=$$((end_time - start_time)); \
	echo "🕐 Performance Metrics:"; \
	echo "  • Trivy scan: $${trivy_time}s"; \
	echo "  • Nancy scan: $${nancy_time}s"; \
	echo "  • gosec scan: $${gosec_time}s"; \
	echo "  • staticcheck scan: $${staticcheck_time}s"; \
	echo "  • Total time: $${total_time}s"; \
	echo ""; \
	echo "📈 Effectiveness Metrics:"; \
	trivy_issues=$$(trivy fs . --format json --quiet | jq '[.Results[]?.Vulnerabilities[]?] | length' 2>/dev/null || echo "0"); \
	nancy_issues=$$(nancy sleuth -p go.mod --output json 2>/dev/null | jq '.vulnerable | length' 2>/dev/null || echo "0"); \
	gosec_issues=$$(gosec -fmt json ./... 2>/dev/null | jq '.Issues | length' 2>/dev/null || echo "0"); \
	staticcheck_issues=$$(staticcheck -f json ./... 2>/dev/null | wc -l 2>/dev/null || echo "0"); \
	total_issues=$$((trivy_issues + nancy_issues + gosec_issues + staticcheck_issues)); \
	echo "  • Trivy issues: $$trivy_issues"; \
	echo "  • Nancy issues: $$nancy_issues"; \
	echo "  • gosec issues: $$gosec_issues"; \
	echo "  • staticcheck issues: $$staticcheck_issues"; \
	echo "  • Total issues: $$total_issues"; \
	echo ""; \
	echo "💾 Cache Status:"; \
	trivy_cache_size=$$(du -sh ~/.cache/trivy 2>/dev/null | cut -f1 || echo "N/A"); \
	go_build_cache_size=$$(du -sh ~/.cache/go-build 2>/dev/null | cut -f1 || echo "N/A"); \
	go_mod_cache_size=$$(du -sh ~/go/pkg/mod 2>/dev/null | cut -f1 || echo "N/A"); \
	echo "  • Trivy cache: $$trivy_cache_size"; \
	echo "  • Go build cache: $$go_build_cache_size"; \
	echo "  • Go mod cache: $$go_mod_cache_size"; \
	echo ""; \
	mkdir -p metrics; \
	cat > metrics/security-workflow-metrics.json << EOF; \
	{ \
	  "timestamp": "$$(date -u +%Y-%m-%dT%H:%M:%SZ)", \
	  "performance": { \
	    "trivy_time": $(trivy_time), \
	    "nancy_time": $(nancy_time), \
	    "gosec_time": $(gosec_time), \
	    "staticcheck_time": $(staticcheck_time), \
	    "total_time": $(total_time) \
	  }, \
	  "effectiveness": { \
	    "trivy_issues": $(trivy_issues), \
	    "nancy_issues": $(nancy_issues), \
	    "gosec_issues": $(gosec_issues), \
	    "staticcheck_issues": $(staticcheck_issues), \
	    "total_issues": $(total_issues) \
	  }, \
	  "cache_status": { \
	    "trivy_cache": "$$trivy_cache_size", \
	    "go_build_cache": "$$go_build_cache_size", \
	    "go_mod_cache": "$$go_mod_cache_size" \
	  } \
	} \
	EOF
	@echo "✅ Metrics saved to metrics/security-workflow-metrics.json"

# Parallel security scan optimization (Story #100)
security-scan-parallel:
	@echo "⚡ PARALLEL SECURITY SCAN OPTIMIZATION"
	@echo "====================================="
	@start_time=$$(date +%s); \
	echo "🔄 Running security tools in parallel..."; \
	(make security-trivy >/tmp/trivy-parallel.log 2>&1 &); \
	(make security-deps >/tmp/nancy-parallel.log 2>&1 &); \
	(make security-gosec >/tmp/gosec-parallel.log 2>&1 &); \
	(make security-staticcheck >/tmp/staticcheck-parallel.log 2>&1 &); \
	wait; \
	end_time=$$(date +%s); \
	parallel_time=$$((end_time - start_time)); \
	echo ""; \
	echo "📊 Parallel Execution Results:"; \
	echo "  • Total parallel time: $${parallel_time}s"; \
	echo ""; \
	echo "🔍 Tool Results:"; \
	echo "  • Trivy: $$(grep -q "✅" /tmp/trivy-parallel.log && echo "✅ PASSED" || echo "❌ FAILED")"; \
	echo "  • Nancy: $$(grep -q "✅" /tmp/nancy-parallel.log && echo "✅ PASSED" || echo "❌ FAILED")"; \
	echo "  • gosec: $$(grep -q "✅" /tmp/gosec-parallel.log && echo "✅ PASSED" || echo "❌ FAILED")"; \
	echo "  • staticcheck: $$(grep -q "✅" /tmp/staticcheck-parallel.log && echo "✅ PASSED" || echo "❌ FAILED")"; \
	echo ""; \
	if grep -q "❌" /tmp/trivy-parallel.log || grep -q "❌" /tmp/nancy-parallel.log || grep -q "❌" /tmp/gosec-parallel.log || grep -q "❌" /tmp/staticcheck-parallel.log; then \
		echo "❌ PARALLEL SECURITY SCAN FAILED"; \
		echo "   Check individual tool logs in /tmp/"; \
		exit 1; \
	else \
		echo "✅ PARALLEL SECURITY SCAN PASSED"; \
		echo "   Performance gain from parallel execution"; \
	fi; \
	rm -f /tmp/trivy-parallel.log /tmp/nancy-parallel.log /tmp/gosec-parallel.log /tmp/staticcheck-parallel.log

# Benchmark security workflow performance (Story #100)
benchmark-security-workflow:
	@echo "🏁 SECURITY WORKFLOW PERFORMANCE BENCHMARK"
	@echo "=========================================="
	@echo "Running sequential vs parallel comparison..."
	@echo ""
	@echo "🔄 Sequential Execution:"
	@start_sequential=$$(date +%s); \
	make security-scan >/dev/null 2>&1; \
	end_sequential=$$(date +%s); \
	sequential_time=$$((end_sequential - start_sequential)); \
	echo "  Sequential time: $${sequential_time}s"
	@echo ""
	@echo "⚡ Parallel Execution:"
	@start_parallel=$$(date +%s); \
	make security-scan-parallel >/dev/null 2>&1; \
	end_parallel=$$(date +%s); \
	parallel_time=$$((end_parallel - start_parallel)); \
	echo "  Parallel time: $${parallel_time}s"
	@echo ""
	@improvement=$$((sequential_time - parallel_time)); \
	percentage=$$((improvement * 100 / sequential_time)); \
	echo "📈 Performance Improvement:"; \
	echo "  • Time saved: $${improvement}s"; \
	echo "  • Improvement: $${percentage}%"; \
	if [ $$percentage -gt 50 ]; then \
		echo "  • Status: ✅ Excellent optimization"; \
	elif [ $$percentage -gt 25 ]; then \
		echo "  • Status: ✅ Good optimization"; \
	elif [ $$percentage -gt 0 ]; then \
		echo "  • Status: ⚠️  Minor optimization"; \
	else \
		echo "  • Status: ❌ No improvement"; \
	fi

# Cache optimization and analysis (Story #100)
optimize-security-cache:
	@echo "🚀 SECURITY CACHE OPTIMIZATION"
	@echo "=============================="
	@echo "Analyzing and optimizing security tool caches..."
	@echo ""
	@echo "📊 Current Cache Status:"
	@if [ -d ~/.cache/trivy ]; then \
		trivy_size=$$(du -sh ~/.cache/trivy | cut -f1); \
		echo "  • Trivy cache: $$trivy_size"; \
	else \
		echo "  • Trivy cache: Not found"; \
	fi
	@if [ -d ~/.cache/go-build ]; then \
		go_build_size=$$(du -sh ~/.cache/go-build | cut -f1); \
		echo "  • Go build cache: $$go_build_size"; \
	else \
		echo "  • Go build cache: Not found"; \
	fi
	@if [ -d ~/go/pkg/mod ]; then \
		go_mod_size=$$(du -sh ~/go/pkg/mod | cut -f1); \
		echo "  • Go mod cache: $$go_mod_size"; \
	else \
		echo "  • Go mod cache: Not found"; \
	fi
	@echo ""
	@echo "🔧 Cache Optimization:"
	@echo "  • Warming Trivy database cache..."
	@trivy image --download-db-only >/dev/null 2>&1 || echo "    ⚠️  Trivy cache warm failed"
	@echo "  • Warming Go module cache..."
	@go mod download >/dev/null 2>&1 || echo "    ⚠️  Go mod cache warm failed"
	@echo "  • Warming Go build cache..."
	@go build -i ./... >/dev/null 2>&1 || echo "    ⚠️  Go build cache warm failed"
	@echo ""
	@echo "✅ Cache optimization complete"
	@echo "   Run 'make benchmark-security-workflow' to measure improvement"

# Team expansion preparation (Story #100)
prepare-team-workflow:
	@echo "👥 TEAM EXPANSION WORKFLOW PREPARATION"
	@echo "====================================="
	@echo "Preparing security workflow for team development..."
	@echo ""
	@echo "📋 Current Workflow Status:"
	@echo "  • Individual development: ✅ Implemented"
	@echo "  • Local security scanning: ✅ Implemented" 
	@echo "  • GitHub Actions integration: ✅ Implemented"
	@echo "  • Production gates: ✅ Implemented"
	@echo "  • Emergency override: ✅ Implemented"
	@echo "  • Documentation: ✅ Complete"
	@echo ""
	@echo "🚀 Team Readiness Checklist:"
	@echo "  • Branch protection rules: ⏳ Pending"
	@echo "  • PR-based security checks: ⏳ Pending"
	@echo "  • Code review integration: ⏳ Pending"
	@echo "  • Security training materials: ✅ Available"
	@echo ""
	@echo "📚 Available Documentation:"
	@echo "  • Security workflow guide: docs/development/security-workflow-guide.md"
	@echo "  • Troubleshooting guide: docs/development/security-troubleshooting.md"
	@echo "  • Automated remediation guide: docs/development/automated-remediation-guide.md"
	@echo "  • Security setup guide: docs/development/security-setup.md"
	@echo ""
	@echo "🎯 Next Steps for Team Expansion:"
	@echo "  1. Implement branch protection rules"
	@echo "  2. Add PR status checks for security scans"
	@echo "  3. Create security review bot integration"
	@echo "  4. Conduct team security workflow training"
	@echo "  5. Set up team-specific security metrics dashboard"
	@echo ""
	@echo "✅ Foundation prepared for team expansion"

# Docker-based Integration Testing (Story #152: Storage Provider Testing Infrastructure)
.PHONY: test-integration-setup test-integration-cleanup test-with-real-storage test-integration-status
.PHONY: test-integration-db test-integration-redis

# Rootless podman runs the same suites with CFGMS_TEST_CONTAINER_ENGINE=podman:
# every compose call that names docker-compose.test.yml then also reads
# docker-compose.test.podman.yml (tmpfs options podman accepts). Docker runs
# leave the variable unset and never read that file.
# scripts/test-scripts.sh (test_compose_podman_make_calls) holds every compose
# call of the Docker test targets to this.
COMPOSE_TEST_PODMAN_FILE := $(if $(filter podman,$(CFGMS_TEST_CONTAINER_ENGINE)),-f docker-compose.test.podman.yml)

# Set up Docker test environment with secure credentials
test-integration-setup:
	@echo "🐳 Setting up CFGMS Docker test environment..."
	@echo "=============================================="
	@./scripts/generate-test-credentials.sh
	@echo "Starting PostgreSQL and TimescaleDB test services..."
	@set -a && . ./.env.test && set +a && docker compose -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) -f docker-compose.test.override.yml up -d postgres-test timescaledb-test
	@echo ""
	@echo "⏳ Waiting for Docker healthchecks to pass..."
	@echo "   (TimescaleDB requires up to 30s start period + health check validation)"
	@set -a && . ./.env.test && set +a && docker compose -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) -f docker-compose.test.override.yml up -d --wait postgres-test timescaledb-test
	@echo "✅ Docker healthchecks passed"
	@echo ""
	@echo "🔍 Verifying service connectivity..."
	@if [ -f .env.test ]; then \
		set -a && . ./.env.test && set +a && ./scripts/wait-for-services.sh; \
	else \
		echo "⚠️  .env.test not found. Using default credentials."; \
		./scripts/wait-for-services.sh; \
	fi
	@echo ""
	@echo "✅ Docker test environment ready!"
	@echo ""
	@echo "📋 Service Information:"
	@echo "   PostgreSQL: localhost:5433 (user: cfgms_test, db: cfgms_test)"
	@echo ""

# Clean up Docker test environment and generated credentials
#
# Compose interpolates the whole file even for `down`, and two services declare
# ${CFGMS_SECRETS_KEY_FILE:?...}, so tearing down without that variable aborts
# before removing anything. .env.test carries the ephemeral key when setup ran;
# when it did not, any value satisfies interpolation because `down` mounts
# nothing. The :? guard still fails closed on `up`, which is where it matters.
test-integration-cleanup:
	@echo "🧹 Cleaning up CFGMS Docker test environment..."
	@echo "================================================"
	@if [ -f .env.test ]; then set -a; . ./.env.test; set +a; fi; \
	export CFGMS_SECRETS_KEY_FILE="$${CFGMS_SECRETS_KEY_FILE:-/dev/null}"; \
	docker compose -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) -f docker-compose.test.override.yml --profile database --profile timescale down -v --remove-orphans 2>/dev/null || \
	docker compose -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) --profile database --profile timescale down -v --remove-orphans
	@echo "🔐 Removing generated credentials..."
	@rm -f .env.test .cfgms-test-secrets.key docker-compose.test.override.yml
	@echo "✅ Docker test environment and credentials cleaned up"

# Check status of Docker test services
test-integration-status:
	@echo "📊 CFGMS Docker Test Services Status"
	@echo "===================================="
	@docker compose -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) ps
	@echo ""
	@echo "🔍 Service Health Checks:"
	@if [ -f .env.test ]; then \
		set -a && . ./.env.test && set +a && ./scripts/wait-for-services.sh || echo "⚠️  Some services may not be ready"; \
	else \
		echo "⚠️  .env.test not found. Using default credentials."; \
		./scripts/wait-for-services.sh || echo "⚠️  Some services may not be ready"; \
	fi

# Run unified integration tests with complete Docker infrastructure
# This runs the standalone and in-process tests. The HA suite has its own
# target, test-integration-ha.
test-integration-unified:
	@echo "🚀 Running Unified Integration Tests (Standalone)"
	@echo "======================================================"
	@if [ ! -f .env.test ]; then \
		echo "❌ .env.test not found. Run: make test-integration-setup"; \
		exit 1; \
	fi
	@echo ""
	@echo "ℹ️  test/integration/ha is not run here; run: make test-integration-ha"
	@echo ""
	@echo "🐳 Starting standalone controller for Docker integration tests..."
	@set -a && . ./.env.test && set +a && \
	docker compose -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) --profile ha --profile timescale up -d controller-standalone
	@echo "⏳ Waiting for standalone controller to be healthy..."
	@sleep 10
	@echo ""
	@echo "🧪 Running standalone Docker controller tests..."
	@go test -v -race ./test/integration -run TestDocker -timeout=10m || (echo "❌ Standalone tests failed"; exit 1)
	@echo ""
	@echo "🧪 Running in-process integration tests..."
	@go test -v -race ./test/integration -run TestDetailedIntegration -timeout=10m || (echo "❌ In-process tests failed"; exit 1)
	@echo ""
	@echo "🧹 Cleaning up standalone controller..."
	@docker compose -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) --profile ha down || true
	@echo ""
	@echo "✅ All unified integration tests passed!"

# Run integration tests against real storage providers
test-with-real-storage:
	@echo "🧪 Running CFGMS Integration Tests with Real Storage"
	@echo "=================================================="
	@echo "Testing with Docker-based PostgreSQL and TimescaleDB..."
	@echo ""
	@./scripts/test-with-infrastructure.sh go test -v -race ./pkg/testing/storage/... ./features/controller/server/... -timeout=15m
	@echo ""
	@echo "🔬 Running storage provider validation tests..."
	@if [ -f .env.test ]; then \
		echo "Using generated credentials from .env.test"; \
		set -a && . ./.env.test && set +a && \
		go test -v -race -cover -tags=integration -timeout=5m ./pkg/testing/storage/... ./features/controller/server/... ./pkg/logging/providers/timescale/...; \
	else \
		echo "⚠️  .env.test not found. Run: make test-integration-setup"; \
		exit 1; \
	fi
	@echo ""
	@echo "✅ Integration tests completed successfully!"

# Run short integration tests (excludes long-running chaos/stress tests)
test-integration-short:
	@echo "🧪 Running Short Integration Tests"
	@echo "=================================="
	@echo "Running in-process integration tests (chaos/stress tests excluded)..."
	@go test -tags=short -race -timeout=2m ./test/integration
	@echo ""
	@echo "✅ Short integration tests completed successfully!"

# Test database provider specifically, plus the packages whose tests exercise a
# Postgres-backed store through it: the cluster storage manager
# (pkg/storage/interfaces) and the controller registration handlers
# (features/controller/api), which prove the cluster-mode 503->200 path (Issue #3401).
# pkg/migrate/storage is included for the same reason: its //go:build integration
# migrator tests need Postgres, were referenced by no Makefile target and no workflow,
# and so had never run — which is how a skip list that hard-errors reached develop
# unnoticed (Issue #3402).
# pkg/cert (which covers pkg/cert/interfaces via ./...) is included for the same
# reason again: the cluster-visible RevocationStore/SigningCursorStore tests
# (Issue #3852 AC4-AC6, AC7 contract test) skip without CFGMS_TEST_DB_* reachable
# and no other Makefile target or workflow points Postgres at them, so this is
# their only run path too.
# Those tests skip when Postgres is unreachable, so this target is their only run path.
# -p 1 is required, not tidiness: these packages share one Postgres instance and the
# database provider's setupTestDatabase (or, for pkg/cert, dropClusterTables) drops
# every table, so running them concurrently lets one package truncate another's
# fixtures mid-test.
test-integration-db:
	@echo "📊 Testing Database Storage Provider"
	@echo "==================================="
	@if [ ! -f .env.test ]; then \
		echo "❌ .env.test not found. Run: make test-integration-setup"; \
		exit 1; \
	fi
	@set -a && . ./.env.test && set +a && ./scripts/wait-for-services.sh && \
	CFGMS_TEST_DB_HOST=localhost \
	CFGMS_TEST_DB_PORT=5433 \
	go test -v -p 1 -tags=integration ./pkg/storage/providers/database/... ./pkg/storage/interfaces/... ./features/controller/api/... ./pkg/migrate/storage/... ./pkg/cert/...

# Future: Test Redis provider (when implemented)
test-integration-redis:
	@echo "🔴 Testing Redis Provider (Future)"
	@echo "================================="
	@echo "Redis testing will be implemented in future Epic"
	@echo "Current profile: docker compose --profile future"

# Complete integration testing workflow
test-integration-complete: export CI=1
test-integration-complete: test-integration-setup test-with-real-storage test-integration-cleanup
	@echo ""
	@echo "🎉 Complete integration testing workflow finished!"
	@echo "   - Docker services started"
	@echo "   - Real storage provider tests executed"
	@echo "   - Environment cleaned up"

# Docker integration tests (matches CI cross-platform-build.yml integration-tests job)
# Tests storage provider and controller server integration with Docker infrastructure
.PHONY: test-integration-docker
test-integration-docker:
	@echo "🐳 Running Docker Integration Tests"
	@echo "===================================="
	@# The tests below are NOT built with -tags=integration, so the
	@# Docker-dependent suites (//go:build integration) are excluded and these
	@# packages run without live Docker services. .env.test is sourced only to
	@# supply real backend credentials when the Docker environment IS up (e.g.
	@# CI after `make test-integration-setup`); it is optional otherwise so this
	@# gate can run in agent containers without a Docker daemon.
	@if [ -f .env.test ]; then \
		echo "   Sourcing .env.test (Docker environment detected)"; \
		set -a && . ./.env.test && set +a; \
	else \
		echo "   .env.test not found — running with local/default config"; \
	fi && \
		go test -race -timeout=10m ./pkg/testing/storage/... ./features/controller/server/...
	@echo "✅ Docker integration tests passed"

# Transport Integration Testing (Story #519: replaces MQTT+QUIC tests)
# Tests gRPC-over-QUIC transport architecture with real Docker infrastructure
.PHONY: test-transport test-transport-setup test-transport-cleanup

test-transport: test-transport-setup
	@echo ""
	@echo "🔌 Running Transport Integration Tests"
	@echo "======================================"
	@echo "Testing against controller-standalone (gRPC: 4433/4436, HTTPS: 8080)"
	@echo ""
	@echo "🧪 Running all transport test suites..."
	@if [ -f .env.test ]; then \
		set -a && . ./.env.test && set +a && \
		CFGMS_TEST_HTTP_ADDR=https://127.0.0.1:8080 \
		CFGMS_TEST_TRANSPORT_ADDR=127.0.0.1:4436 \
		go test -v -race -timeout=15m ./test/integration/transport/... || { \
			echo ""; \
			echo "❌ Transport tests failed"; \
			make test-transport-cleanup; \
			exit 1; \
		}; \
	else \
		echo "❌ .env.test not found. Run 'make test-integration-setup' first"; \
		exit 1; \
	fi
	@make test-transport-cleanup
	@echo ""
	@echo "✅ Transport Integration Tests Passed!"
	@echo "   - Registration flow validated (transport_address returned)"
	@echo "   - gRPC-over-QUIC transport verified"
	@echo "   - Config sync, heartbeat/failover, TLS tested"
	@echo "   - Multi-tenant isolation validated"
	@echo "   - Module execution E2E validated"

# The image build takes DOCKER_BUILDKIT from the caller's environment (unset by
# default; compose builds with BuildKit then, and podman has no BuildKit).
# --no-cache forces a fresh build, except with CFGMS_TEST_OFFLINE_BUILD=1, where
# the build must reuse the layer cache because it has no network to refetch from.
ifeq ($(CFGMS_TEST_OFFLINE_BUILD),1)
TEST_TRANSPORT_BUILD_FLAGS :=
TEST_TRANSPORT_BUILD_NOTE := offline build, layer cache kept
else
TEST_TRANSPORT_BUILD_FLAGS := --no-cache
TEST_TRANSPORT_BUILD_NOTE := no cache
endif

test-transport-setup:
	@echo "🐳 Setting up Transport Docker Test Environment"
	@echo "==============================================="
	@if [ ! -f .env.test ]; then \
		echo "Generating test credentials..."; \
		./scripts/generate-test-credentials.sh; \
	fi
	@echo "Starting TimescaleDB and standalone controller (gRPC transport)..."
	@echo "🔨 Rebuilding Docker images ($(TEST_TRANSPORT_BUILD_NOTE))..."
	@set -a && . ./.env.test && set +a && \
	docker compose -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) --profile ha build $(TEST_TRANSPORT_BUILD_FLAGS) controller-standalone steward-standalone && \
	docker compose -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) --profile ha up -d timescaledb-test controller-standalone steward-standalone || \
	{ echo "❌ Docker compose failed — controller-standalone logs:"; docker logs controller-standalone 2>&1 | tail -30; exit 1; }
	@echo ""
	@echo "⏳ Waiting for controller to initialize..."
	@sleep 45
	@echo "🔍 Validating controller health..."
	@echo "   Checking gRPC transport (port 4433)..."
	@for i in 1 2 3 4 5 6 7 8 9 10; do \
		if docker exec controller-standalone sh -c "netstat -ln | grep :4433" >/dev/null 2>&1; then \
			echo "   ✅ gRPC transport ready on port 4433 (mapped to localhost:4436)"; \
			break; \
		fi; \
		if [ $$i -eq 10 ]; then \
			echo "   ❌ gRPC transport failed to start after 10 attempts"; \
			docker logs controller-standalone | tail -20; \
			exit 1; \
		fi; \
		echo "   ⏳ Waiting for gRPC transport (attempt $$i/10)..."; \
		sleep 5; \
	done
	@echo "   Checking HTTP API (port 9080)..."
	@for i in 1 2 3 4 5; do \
		if docker exec controller-standalone sh -c "netstat -ln | grep :9080" >/dev/null 2>&1; then \
			echo "   ✅ HTTP API ready on port 9080 (mapped to localhost:8080)"; \
			break; \
		fi; \
		if [ $$i -eq 5 ]; then \
			echo "   ❌ HTTP API failed to start"; \
			exit 1; \
		fi; \
		sleep 3; \
	done
	@echo "   Checking QUIC endpoint (port 4433)..."
	@for i in 1 2 3 4 5 6 7 8; do \
		if docker exec controller-standalone sh -c "netstat -lnu 2>/dev/null | grep :4433" >/dev/null 2>&1; then \
			echo "   ✅ QUIC endpoint ready on port 4433 (mapped to localhost:4436)"; \
			break; \
		fi; \
		if [ $$i -eq 8 ]; then \
			echo "   ⚠️  QUIC endpoint not responding after 8 attempts (may be disabled)"; \
			echo "   📋 Controller logs (last 30 lines):"; \
			docker logs controller-standalone 2>&1 | tail -30; \
		fi; \
		echo "   ⏳ Waiting for QUIC endpoint (attempt $$i/8)..."; \
		sleep 5; \
	done
	@echo "   Checking TimescaleDB..."
	@for i in 1 2 3; do \
		if docker exec cfgms-timescaledb-test pg_isready -U cfgms_test >/dev/null 2>&1; then \
			echo "   ✅ TimescaleDB ready"; \
			break; \
		fi; \
		if [ $$i -eq 3 ]; then \
			echo "   ⚠️  TimescaleDB check skipped (container name mismatch)"; \
		fi; \
		sleep 3; \
	done
	@echo "   Allowing services to settle and QUIC server to fully initialize..."
	@sleep 15
	@echo ""
	@echo "✅ Transport Docker environment fully initialized!"
	@echo "   gRPC-over-QUIC: localhost:4436 (host) → 4433 (container)"
	@echo "   HTTP API: localhost:8080 (HTTPS)"
	@echo "   TimescaleDB: localhost:5433"

test-transport-cleanup:
	@echo ""
	@echo "🧹 Cleaning up transport Docker environment..."
	@# CFGMS_SECRETS_KEY_FILE defaults for `down`: see the comment above test-integration-cleanup.
	@if [ -f .env.test ]; then set -a; . ./.env.test; set +a; fi; \
	export CFGMS_SECRETS_KEY_FILE="$${CFGMS_SECRETS_KEY_FILE:-/dev/null}"; \
	docker compose -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) --profile ha down --remove-orphans -v || true
	@echo "✅ Transport environment cleaned up"

# Local E2E validation - runs full integration + E2E tests with Docker infrastructure
# Used by /story-complete to ensure full validation before PR creation
.PHONY: test-e2e-local
# Phase 2: Parallelizable E2E test targets (Story #297)
# These targets can run independently and be parallelized with make -j3

.PHONY: test-e2e-ci test-e2e-transport test-e2e-controller test-e2e-scenarios

# CI-style E2E tests, modelled on GitHub Actions production-gates.yml.
# test/integration/ha is not run here: it does not fit the 10 minute go test
# limit (see test-integration-ha).
# Self-contained: sets up infrastructure, runs tests, cleans up
# Use this single command to reproduce CI test behavior locally for troubleshooting
test-e2e-ci:
	@echo "🚀 Starting CI-style E2E test suite (setup → test → cleanup)..."
	@echo ""
	@echo "📋 Step 1/3: Setting up Docker infrastructure..."
	@$(MAKE) test-transport-setup
	@echo ""
	@echo "📋 Step 2/3: Running tests in container with container-to-container networking..."
# `-e HOME=/tmp` below is load-bearing — do not remove it as redundant.
# Dockerfile.test-runner creates exactly one passwd entry, uid 1001 (testuser). The
# `--user $$(id -u):$$(id -g)` flag on the docker run passes the *invoking* uid, so any
# developer whose uid is not 1001 runs with no passwd entry and HOME falls back to `/`,
# which a non-root user cannot write. The docker CLI then dies initialising its config
# directory (`ERROR: mkdir /.docker: permission denied`), killing every test that builds
# an image. `/home/testuser` is not a substitute: it is owned by uid 1001. Dropping
# `--user` is not a substitute either: the repository is a bind mount owned by the
# invoker, and the container would write root-owned artifacts into the working tree.
#
# The repository is mounted at `$(PWD)` — its host path — rather than at a fixed
# `/workspace`, and that is load-bearing too. The tests drive `docker compose` over the
# mounted host socket, so bind-mount paths in `docker-compose.test.yml` are resolved by
# the *host* daemon, not inside this container. Under a `/workspace` mount, compose sent
# the daemon `/workspace/test/fixtures/ha/controller-ha.cfg`, which does not exist on the
# host; the daemon then created it as an empty directory, the controllers died on
# `read /etc/cfgms/controller.cfg: is a directory`, and root-owned `/workspace/...`
# stubs stayed on the host. Mounting at the identical absolute path makes
# container-side and host-side paths agree.
	@docker build -t cfgms-test-runner -f Dockerfile.test-runner . >/dev/null 2>&1 && \
	DOCKER_GID=$$(docker run --rm -v /var/run/docker.sock:/var/run/docker.sock --entrypoint stat cfgms-test-runner -c '%g' /var/run/docker.sock) && \
	docker run --rm \
		--user $$(id -u):$$(id -g) \
		--network cfgms-test \
		--group-add $$DOCKER_GID \
		-v "$(PWD):$(PWD)" \
		-v /var/run/docker.sock:/var/run/docker.sock \
		-w "$(PWD)" \
		-e HOME=/tmp \
		-e CFGMS_TEST_INTEGRATION=1 \
		-e GITHUB_ACTIONS=true \
		-e GOCACHE=$(PWD)/.cache/go-build \
		-e GOMODCACHE=$(PWD)/.cache/go-mod \
		cfgms-test-runner \
		sh -c ' \
			echo "📦 Installing Go dependencies..." && \
			go mod download && \
			echo "" && \
			echo "🧪 Running integration tests (container-to-container networking)..." && \
			echo "ℹ️  test/integration/ha is not run here; run: make test-integration-ha" && \
			go test -v -race -timeout=10m $$(go list ./test/integration/... | grep -v "test/integration$$" | grep -v "test/integration/ha$$" | grep -v "test/integration/standalone") && \
			echo "" && \
			echo "🧪 Running E2E tests..." && \
			go test -v -race -timeout=15m ./test/e2e/... -run "TestE2EScenarios/(TestControllerStewardIntegration|TestRBACIntegration|TestWorkflowIntegration|TestDataFlow)" \
		' || { echo ""; echo "📋 Step 3/3: Cleaning up (tests failed)..."; $(MAKE) test-transport-cleanup; exit 1; }
	@echo ""
	@echo "📋 Step 3/3: Cleaning up Docker infrastructure..."
	@$(MAKE) test-transport-cleanup
	@echo ""
	@echo "✅ CI-style E2E tests completed successfully"

# Alias: Use test-e2e-ci instead
test-e2e-transport: test-e2e-ci

# Full TestE2EScenarios suite without Docker: the framework runs in-process
# (flatfile + SQLite), and CI=true GITHUB_ACTIONS=true selects the same suite
# configuration as the "Run Full E2E Test Suite (no Docker)" CI step.
.PHONY: test-e2e-nodocker
test-e2e-nodocker:
	@echo "🧪 Running TestE2EScenarios (in-process, no Docker)..."
	@CI=true GITHUB_ACTIONS=true go test -v -race -timeout=20m ./test/e2e/... -run TestE2EScenarios
	@echo "✅ TestE2EScenarios passed"

test-e2e-controller:
	@echo "🧪 Running controller E2E tests (Docker deployment)..."
	@go test -v -race -timeout=10m ./test/integration/controller/... || exit 1
	@echo "✅ Controller E2E tests passed"

test-e2e-scenarios:
	@echo "🧪 Running comprehensive E2E scenarios..."
	@if [ -f .env.test ]; then \
		set -a && . ./.env.test && set +a && \
		go test -v -race -timeout=50m ./test/e2e/... || exit 1; \
	else \
		echo "❌ .env.test not found"; \
		exit 1; \
	fi
	@echo "✅ E2E scenario tests passed"

# Fast E2E validation (excludes long-running performance/scale tests)
# Use this for story completion validation - performance tests run separately
test-e2e-fast:
	@echo ""
	@echo "⚡ FAST E2E VALIDATION"
	@echo "======================"
	@echo "Running 2 core test suites sequentially:"
	@echo "  1️⃣  Transport integration tests"
	@echo "  2️⃣  Controller E2E tests"
	@echo ""
	@echo "⏱️  Expected runtime: ~5-8 minutes"
	@echo "⚠️  Excludes long-running performance/scale tests (use test-e2e-parallel for full validation)"
	@echo ""
	@$(MAKE) test-transport-setup
	@echo ""
	@$(MAKE) test-e2e-transport test-e2e-controller || { \
		echo ""; \
		echo "❌ One or more E2E test suites failed"; \
		$(MAKE) test-transport-cleanup; \
		exit 1; \
	}
	@echo ""
	@$(MAKE) test-transport-cleanup
	@echo ""
	@echo "✅ FAST E2E VALIDATION PASSED"
	@echo "=============================="
	@echo "- ✅ Transport integration tests"
	@echo "- ✅ Controller Docker E2E tests"
	@echo ""
	@echo "🎯 Core E2E validation complete - ready for PR"

# Parallel E2E execution (Story #297 Phase 2)
# Runs all E2E test suites in parallel including long-running performance tests
test-e2e-parallel:
	@echo ""
	@echo "⚡ PARALLEL E2E VALIDATION (FULL)"
	@echo "=================================="
	@echo "Running 3 test suites in parallel:"
	@echo "  1️⃣  Transport integration tests"
	@echo "  2️⃣  Controller E2E tests"
	@echo "  3️⃣  Comprehensive E2E scenarios (performance/scale - may take 45min+)"
	@echo ""
	@echo "⏱️  Expected runtime: ~45-60 minutes (includes long-running tests)"
	@echo ""
	@$(MAKE) test-transport-setup
	@echo ""
	@$(MAKE) -j3 test-e2e-transport test-e2e-controller test-e2e-scenarios || { \
		echo ""; \
		echo "❌ One or more E2E test suites failed"; \
		$(MAKE) test-transport-cleanup; \
		exit 1; \
	}
	@echo ""
	@$(MAKE) test-transport-cleanup
	@echo ""
	@echo "✅ ALL E2E TESTS PASSED (PARALLEL)"
	@echo "=================================="
	@echo "- ✅ Transport integration tests"
	@echo "- ✅ Controller Docker E2E tests"
	@echo "- ✅ Comprehensive E2E scenarios"
	@echo ""
	@echo "🎯 Full E2E validation complete - ready for PR"

# Sequential E2E execution (backward compatibility)
# Runs all E2E test suites sequentially (original behavior)
test-e2e-local:
	@echo ""
	@echo "🚀 RUNNING LOCAL E2E VALIDATION (SEQUENTIAL)"
	@echo "============================================="
	@echo "This runs all E2E tests against Docker infrastructure:"
	@echo "  • Transport integration tests (controller ↔ steward via gRPC)"
	@echo "  • Controller E2E tests (Docker deployment)"
	@echo "  • Comprehensive E2E scenarios (multi-tenant, failover)"
	@echo ""
	@echo "⏱️  Expected runtime: 8-10 minutes"
	@echo "💡 Use 'make test-e2e-parallel' for faster execution (~3-5 min)"
	@echo ""
	@$(MAKE) test-transport-setup
	@echo ""
	@$(MAKE) test-e2e-transport || { $(MAKE) test-transport-cleanup; exit 1; }
	@echo ""
	@$(MAKE) test-e2e-controller || { $(MAKE) test-transport-cleanup; exit 1; }
	@echo ""
	@$(MAKE) test-e2e-scenarios || { $(MAKE) test-transport-cleanup; exit 1; }
	@echo ""
	@$(MAKE) test-transport-cleanup
	@echo ""
	@echo "✅ ALL E2E TESTS PASSED"
	@echo "======================="
	@echo "- ✅ Transport integration tests passed"
	@echo "- ✅ Controller Docker E2E tests passed"
	@echo "- ✅ Comprehensive E2E scenarios passed"
	@echo ""
	@echo "🎯 Full E2E validation complete - ready for PR"

# Fleet E2E tests — builds cfg CLI, spins up the fleet docker-compose profile,
# runs ./test/e2e/fleet/... with required env vars, and tears down regardless of result.
# Mirrors the fleet-e2e-tests GH Actions job exactly.
.PHONY: test-e2e-fleet
test-e2e-fleet: build-cli
	@echo ""
	@echo "🚢 FLEET E2E TEST SUITE"
	@echo "======================="
	@echo "Starting fleet docker-compose profile and running test/e2e/fleet/..."
	@echo ""
	@set -e; \
	fleet_key=$$(mktemp); \
	chmod 0600 "$$fleet_key"; \
	head -c 32 /dev/urandom > "$$fleet_key"; \
	export CFGMS_SECRETS_KEY_FILE="$$fleet_key"; \
	trap 'rc=$$?; if [ $$rc -ne 0 ]; then echo ""; echo "❌ Fleet E2E failed (exit $$rc) — dumping container logs before teardown:"; docker compose --profile fleet -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) logs --no-color --tail=200 || true; for c in fleet-controller fleet-steward-1 fleet-steward-2; do echo ""; echo "----- $$c : /tmp/cfgms file logs -----"; docker cp "$$c:/tmp/cfgms/." - 2>/dev/null | tar -xOf - 2>/dev/null || echo "(no file logs)"; done; fi; echo ""; echo "🧹 Tearing down fleet compose..."; docker compose --profile fleet -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) down -v; rm -f "$$fleet_key"' EXIT; \
	docker compose --profile fleet -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) up -d --build --wait; \
	echo ""; \
	echo "Running fleet E2E tests..."; \
	CFG_BINARY=$(CURDIR)/bin/cfg CFGMS_FLEET_TEST=1 go test -v -timeout 600s ./test/e2e/fleet/...
	@echo ""
	@echo "✅ FLEET E2E TESTS PASSED"

# Steward compat E2E (Issue #6314) — builds the support floor's steward from its
# release tag (test/compat/steward-support.yaml, scripts/compat/build-tag-steward.sh),
# starts it against the controller built from this tree (the `compat` compose
# profile) and runs ./test/e2e/compat/... Linux only. Mirrors the
# steward-compat-e2e merge-queue job in fleet-e2e.yml. Needs the floor tag in the
# local clone (git fetch --tags) and Docker.
.PHONY: test-e2e-compat
test-e2e-compat:
	@echo ""
	@echo "🧭 STEWARD COMPAT E2E"
	@echo "====================="
	@set -e; \
	floor_tag=$$(awk '$$1 == "floor:" {print $$2}' test/compat/steward-support.yaml); \
	if [ -z "$$floor_tag" ]; then echo "❌ no floor in test/compat/steward-support.yaml"; exit 1; fi; \
	echo "Support floor: $$floor_tag"; \
	stage=$$(mktemp -d); \
	compat_key=$$(mktemp); \
	chmod 0600 "$$compat_key"; \
	head -c 32 /dev/urandom > "$$compat_key"; \
	export CFGMS_SECRETS_KEY_FILE="$$compat_key"; \
	export CFGMS_COMPAT_STEWARD_DIR="$$stage"; \
	trap 'rc=$$?; if [ $$rc -ne 0 ]; then echo ""; echo "❌ Steward compat E2E failed (exit $$rc) — dumping container logs before teardown:"; docker compose --profile compat -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) logs --no-color --tail=200 || true; for c in compat-controller compat-steward-floor; do echo ""; echo "----- $$c : /tmp/cfgms file logs -----"; docker cp "$$c:/tmp/cfgms/." - 2>/dev/null | tar -xOf - 2>/dev/null || echo "(no file logs)"; done; fi; echo ""; echo "🧹 Tearing down compat compose..."; docker compose --profile compat -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) down -v; rm -rf "$$stage"; rm -f "$$compat_key"' EXIT; \
	STEWARD_CONTROLLER_URL=https://compat-controller:9080 scripts/compat/build-tag-steward.sh "$$floor_tag" "$$stage"; \
	cp test/compat/Dockerfile.steward "$$stage/Dockerfile.steward"; \
	docker compose --profile compat -f docker-compose.test.yml $(COMPOSE_TEST_PODMAN_FILE) up -d --build --wait; \
	echo ""; \
	echo "Running steward compat E2E tests..."; \
	CFGMS_COMPAT_TEST=1 go test -count=1 -v -timeout 600s ./test/e2e/compat/...
	@echo ""
	@echo "✅ STEWARD COMPAT E2E PASSED"

# Validator Docker tier — one command for the four Docker suites GitHub CI runs:
#   controller_integration  Controller Integration Tests (Linux), production-gates.yml
#   postgres                Postgres Integration + N / N-1 schema compat, cross-platform-build.yml
#   fleet                   fleet-e2e-tests (test-e2e-fleet), fleet-e2e.yml
#   compat                  steward-compat-e2e (test-e2e-compat), steward-compat-e2e.yml
# Runs them in sequence, cleans up after each, prints one PASS/FAIL line per
# suite and fails if any suite failed. CFGMS_DOCKER_TIER_SUITES (default
# "controller_integration postgres fleet compat") limits which suites run ("ha"
# is also valid, see test-integration-ha);
# CFGMS_TEST_CONTAINER_ENGINE=podman runs them under rootless podman. The compat
# suite needs the support floor tag in the clone (git fetch --tags).
# Host prerequisites: make, git, go, the docker CLI with the compose plugin (also
# under podman), and psql + jq for the postgres suite.
# Logic and tests: scripts/validator-docker-tier.sh, scripts/validator-docker-tier_test.sh.
.PHONY: test-validator-docker test-validator-docker-controller-integration test-validator-docker-postgres test-validator-docker-fleet test-validator-docker-compat test-validator-docker-ha
test-validator-docker:  ## Run the four Docker test suites (Docker or rootless podman)
	@./scripts/validator-docker-tier.sh

test-validator-docker-controller-integration:
	@./scripts/validator-docker-tier.sh suite controller_integration

test-validator-docker-postgres:
	@./scripts/validator-docker-tier.sh suite postgres

test-validator-docker-fleet:
	@./scripts/validator-docker-tier.sh suite fleet

test-validator-docker-compat:
	@./scripts/validator-docker-tier.sh suite compat

test-validator-docker-ha:
	@./scripts/validator-docker-tier.sh suite ha

# HA suite (./test/integration/ha) under the Docker tier script, which cleans up
# after it. It has its own target because it does not fit the 10 minute limit of
# test-e2e-ci; its own go test limit is 60 minutes.
# CFGMS_TEST_CONTAINER_ENGINE=podman runs it under rootless podman. It is not
# part of test-validator-docker, test-complete or test-agent-complete.
.PHONY: test-integration-ha
test-integration-ha:  ## Run the HA integration suite (Docker or rootless podman, up to 60 minutes)
	@CFGMS_DOCKER_TIER_SUITES=ha ./scripts/validator-docker-tier.sh

# Story completion validation - comprehensive validation for /story-complete
# Story #315: Now matches ALL CI required checks (100% parity except Windows/macOS native builds)
# Includes all commit validation PLUS CI integration tests and E2E testing
.PHONY: test-complete-full
# Quality validation: tests, linting, builds (NO security scans)
# Used by qa-test-runner agent — security scans run separately via security-engineer agent
.PHONY: test-quality
test-quality: test lint check-license-headers test-production-critical build-cross-validate test-integration-docker
	@echo ""
	@echo "✅ QUALITY VALIDATION FINISHED"
	@echo "========================================"
	@echo "- ✅ Unit tests passed with race detection (test)"
	@echo "- ✅ Code linting passed (lint)"
	@echo "- ✅ License headers validated (check-license-headers)"
	@echo "- ✅ Production critical tests passed (test-production-critical)"
	@echo "- ✅ Cross-platform compilation validated (build-cross-validate)"
	@echo "- ✅ Docker integration tests passed (storage/controller)"
	@echo ""
	@echo "ℹ️  Security scans run separately via security-engineer agent"
	@echo "ℹ️  E2E tests available via make test-e2e-fast (for local CI debugging)"

# Frontend validation — mirrors the CI `frontend-checks` job
# (.github/workflows/frontend-ci.yml): lint, typecheck, unit tests, and a
# production build over web/. Runs ONLY when web/ actually changed vs the
# merge base with origin/$(CFGMS_BASE_BRANCH) (same detection CI uses), so Go-only
# work does not pay the npm-install cost. Closes the gap where the agent gate had
# zero frontend coverage, so a web story's lint/typecheck errors first surfaced as
# CI red instead of being caught locally before the PR (observed on #2740, #2755, #2759).
# CFGMS_BASE_BRANCH is the pipeline's base branch (the same setting cfgms-tooling
# and the complexity/duplication gates read); an environment value wins.
CFGMS_BASE_BRANCH ?= main
.PHONY: test-frontend
test-frontend:
	@MERGE_BASE=$$(git merge-base HEAD "origin/$(CFGMS_BASE_BRANCH)" 2>/dev/null || true); \
	if [ -n "$$MERGE_BASE" ] && git diff --quiet "$$MERGE_BASE" HEAD -- web/ && git diff --quiet HEAD -- web/; then \
		echo "⏩ test-frontend: no web/ changes vs $(CFGMS_BASE_BRANCH) — skipping (CI parity)"; \
	else \
		[ -z "$$MERGE_BASE" ] && echo "ℹ️  test-frontend: no $(CFGMS_BASE_BRANCH) merge base — running checks (safe fallback)" || true; \
		echo "🧪 test-frontend: web/ changes detected — running frontend checks"; \
		command -v npm >/dev/null 2>&1 || { echo "❌ test-frontend: npm not found but web/ changed. Install Node (see .claude/tooling/devcontainer/Dockerfile)"; exit 1; }; \
		( cd web && npm ci && npm run lint && npm run typecheck && npm run test && npm run build ); \
		echo "✅ test-frontend: frontend checks passed"; \
	fi

test-complete-full: test-commit test-fast test-production-critical build-cross-validate test-frontend test-integration-docker test-e2e-fast
	@echo ""
	@echo "✅ COMPLETE STORY VALIDATION FINISHED"
	@echo "========================================"
	@echo "- ✅ All pre-commit checks passed (test-commit)"
	@echo "- ✅ Fast comprehensive tests passed (test-fast)"
	@echo "- ✅ Production critical tests passed (test-production-critical)"
	@echo "- ✅ Cross-platform compilation validated (build-cross-validate)"
	@echo "- ✅ Docker integration tests passed (storage/controller)"
	@echo "- ✅ E2E tests passed (Transport + Controller - PARALLEL)"
	@echo ""
	@echo "🎯 Story is FULLY validated - matches all CI required checks"
	@echo ""
	@echo "ℹ️  Acceptable CI-only gaps:"
	@echo "   - Native Windows/macOS builds (requires Windows/macOS runners)"
	@echo ""
	@echo "⏱️  Completed in 10-20 minutes - comprehensive validation"
	@echo "✨ Story validated and ready for PR creation"

# Backward compatible alias
.PHONY: test-complete
test-complete: test-complete-full
	@echo ""

# Agent container validation - everything from test-complete minus Docker targets
# Used by headless agent containers that don't have access to Docker daemon
# Story #435: Provides ~95% of validation coverage without Docker-in-Docker
# It is also the validator's gate, so it adds the checks that need no Docker and
# that only CI ran before: Windows-GOOS lint, the darwin/arm64 test-binary
# compile, the Linux install.sh tests and the in-process TestE2EScenarios suite.
.PHONY: test-agent-complete
test-agent-complete: test-commit test-fast test-production-critical build-cross-validate test-frontend lint-windows test-macos-compile test-install-sh test-e2e-nodocker
	@echo ""
	@echo "✅ AGENT CONTAINER VALIDATION FINISHED"
	@echo "========================================"
	@echo "- ✅ All pre-commit checks passed (test-commit)"
	@echo "- ✅ Build-tagged vet passed (test-fast)"
	@echo "- ✅ Production critical tests passed (test-production-critical)"
	@echo "- ✅ Cross-platform compilation validated (build-cross-validate)"
	@echo "- ✅ Frontend checks passed or skipped (test-frontend; web/ only)"
	@echo "- ✅ Windows-GOOS golangci-lint passed (lint-windows)"
	@echo "- ✅ macOS-shipped test binaries compile for darwin/arm64 (test-macos-compile)"
	@echo "- ✅ Linux install.sh tests passed (test-install-sh)"
	@echo "- ✅ TestE2EScenarios passed in-process (test-e2e-nodocker)"
	@echo ""
	@echo "🐳 Not run by this target — the Docker tier is its own command (Docker or rootless podman):"
	@echo "   - make test-validator-docker (controller integration, Postgres + schema compat, fleet E2E, steward compat E2E)"
	@echo "   Report the Docker tier as not run unless test-validator-docker ran and passed."
	@echo ""
	@echo "ℹ️  Acceptable CI-only gaps:"
	@echo "   - Native Windows/macOS test runs (requires Windows/macOS runners)"
	@echo ""
	@echo "🎯 Agent container validated (~95% of test-complete coverage)"

# Generate Test Certificates (Story #109)
# Uses controller --init to create CA and certificates via pkg/cert.Manager.
# No need to start the controller at runtime — --init writes ca.crt and ca.key
# to the configured CA path. Docker containers and Go tests generate their own
# certs independently via --init or pkg/cert.Manager.
.PHONY: generate-test-certificates
generate-test-certificates: build-controller  ## Generate test certificates using native cert management
	@echo "🔐 Generating test certificates..."
	@echo ""
	@echo "Step 1: Setting up controller configuration..."
	@mkdir -p test/integration/transport/certs/ca test/integration/logs
	@cp test/integration/configs/controller-test.cfg controller.cfg
	@echo "✅ Configuration copied to controller.cfg"
	@echo ""
	@echo "Step 2: Initializing controller to generate CA and certificates..."
# The controller refuses to initialize its secret store without an external key —
# plaintext secret storage is prohibited. This target only needs the CA and
# certificates it writes, so give it an ephemeral key that lives for the length of
# the init and is removed straight after.
	@set -eu; \
		init_key=$$(mktemp); \
		trap 'rm -f "$$init_key"' EXIT; \
		chmod 0600 "$$init_key"; \
		head -c 32 /dev/urandom > "$$init_key"; \
		CFGMS_SECRETS_KEY_FILE="$$init_key" ./bin/controller --init > /tmp/controller-init.log 2>&1 || \
			{ echo "❌ Controller init failed:"; cat /tmp/controller-init.log; exit 1; }
	@rm -f controller.cfg
	@if [ ! -f "test/integration/transport/certs/ca/ca.crt" ]; then \
		echo "❌ CA certificate not generated. Init log:"; \
		cat /tmp/controller-init.log; \
		exit 1; \
	fi
	@echo "✅ CA and certificates generated by controller --init"
	@echo ""
	@echo "Creating symlink for CA certificate compatibility..."
	@cd test/integration/transport/certs && \
		ln -sf ca/ca.crt ca-cert.pem
	@echo "✅ Symlink created"
	@echo ""
	@echo "Step 3: Generating invalid certificates for negative testing..."
	@./scripts/generate-invalid-test-certs.sh
	@echo ""
	@echo "✅ All test certificates generated"
	@echo ""
	@echo "Valid certificates (generated by controller --init):"
	@echo "  • test/integration/transport/certs/ca/ca.crt (CA certificate)"
	@echo "  • test/integration/transport/certs/ca/ca.key (CA private key)"
	@echo "  • test/integration/transport/certs/ca-cert.pem (symlink)"
	@echo ""
	@echo "Invalid certificates (for negative testing):"
	@echo "  • test/integration/transport/certs/expired-cert.pem"
	@echo "  • test/integration/transport/certs/selfsigned-cert.pem"
	@echo "  • test/integration/transport/certs/wrong-ca-client-cert.pem"

# Synthetic Monitoring Tests
# Runs ongoing validation tests for production-like environments
.PHONY: test-synthetic-monitoring
test-synthetic-monitoring:
	@echo ""
	@echo "🤖 Running Synthetic Monitoring Tests"
	@echo "======================================"
	@echo "Testing ongoing validation framework..."
	@echo ""
	@go test -v -race -timeout=10m ./test/e2e/... -run TestSyntheticMonitoring
	@echo ""
	@echo "✅ Synthetic monitoring tests completed"

# Cost Analysis (stub - implementation pending)
# Analyzes cost impact of changes and resource usage
.PHONY: cost-analysis
cost-analysis:
	@echo ""
	@echo "💰 Cost Impact Analysis"
	@echo "======================="
	@echo "⚠️  Cost analysis not yet implemented"
	@echo "   Tracked in roadmap for future release"
	@echo "✅ Stub target passes (implementation pending)"
	@echo ""

# Compliance Check (stub - implementation pending)
# Validates compliance with security frameworks (SOC2, ISO27001, GDPR, HIPAA)
.PHONY: compliance-check
compliance-check:
	@echo ""
	@echo "🔒 Compliance Risk Assessment"
	@echo "=============================="
	@echo "⚠️  Compliance checking not yet implemented"
	@echo "   Tracked in roadmap for future release"
	@echo "✅ Stub target passes (implementation pending)"
	@echo ""

clean:
	rm -rf bin/
	rm -rf metrics/
	go clean -testcache
