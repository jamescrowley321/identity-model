# py-identity-model Makefile
# Run `make help` to see all available targets.

CONFORMANCE_SERVER ?= https://www.certification.openid.net/
ACTION ?= create

# The Python package lives under py/ (CONS-2.1). Two uv invocation modes:
#   UVPY   — cwd=py/, for commands whose paths are Python-package-internal
#            (src/tests, packages/…); the shared .env.* profiles at the repo
#            root are reached as ../.env.* .
#   UVROOT — cwd=repo-root, py/ env, for commands whose paths are repo-root
#            relative (spec/, root .env globbing, mkdocs.yml).
#
# Both install every workspace member (fastapi-identity-model, the examples).
# Without --all-packages, which tests run would depend on whatever last synced
# the venv: tests needing a member importorskip and pass green when it's absent.
UVPY := uv run --directory py --all-packages
UVROOT := uv run --project py --all-packages
# UVCONF — cwd=repo-root, the conformance harness's own locked env
# (conformance/pyproject.toml + conformance/uv.lock, which point at py/ by path,
# so the harness always runs the libraries in this tree; see conformance/README.md).
UVCONF := uv run --frozen --project conformance

# The release tooling, as ONE definition. `tools/` holds the drivers that decide
# what gets released, so their tests must run against the same python-semantic-
# release and GitPython the release jobs use — test_release_parsers.py builds
# real `git.Commit` objects, and a different GitPython tests a different pipeline.
#
# Deliberately NOT a uv dependency group: PSR requires `click<8.5.0,~=8.1.0`, so
# locking it would drag the whole py/ resolution down to click 8.1.x — for flask,
# uvicorn, mkdocs and mutmut alike — from the 8.4.x py/ resolves today. The 8.1.x
# range is covered by GHSA-47fr-3ffg-hgmw / CVE-2026-7246 (click.edit() command
# injection, fixed in 8.3.3). Pallets disputes that record; the advisory databases
# still carry it and this repo's scanners gate on the databases, so a downgrade
# into that range fails CI whatever the dispute settles as. Release tooling runs in an ephemeral uvx/uv
# env and is not a project dependency; keeping it out of uv.lock keeps that
# constraint out of the project's dependency graph.
#
# gitpython is a FLOOR, not the old `<3.1.60` ceiling: <=3.1.58 carries a
# critical RCE advisory (GHSA-284h-m62q-gf8w). See .github/workflows/release.yml.
# tools/tests/test_release_tooling_pins.py fails if this and the workflow drift.
PSR_TOOLING := --with "python-semantic-release==10.6.2" --with "gitpython>=3.1.59"

# ── Build ────────────────────────────────────────────────────────────

.PHONY: build-dist
build-dist: ## Build wheel and sdist
	cd py && uv sync --all-packages && uv build

.PHONY: upload-dist
upload-dist: ## Publish package to PyPI
	cd py && uv publish

# ── Lint ─────────────────────────────────────────────────────────────

.PHONY: lint
lint: ## Run every pre-commit hook: lint + unit tests for Python, Go and Rust
	$(UVROOT) pre-commit run -a

.PHONY: lint-py
lint-py: ## ruff lint + format (fixes in place, fails if it changed anything) and pyrefly over the whole workspace
	$(UVROOT) ruff check --fix --exit-non-zero-on-fix
	$(UVROOT) ruff format --exit-non-zero-on-format
	$(UVPY) --group load pyrefly check

# ── Tests ────────────────────────────────────────────────────────────

.PHONY: test
test: ## Run all tests (unit + integration)
	$(UVPY) pytest src/tests -v -n auto --cov=src/py_identity_model --cov-report=term-missing --cov-report=html --cov-fail-under=80 --ignore=src/tests/benchmarks -p no:benchmark

.PHONY: test-unit
test-unit: ## Run unit tests only
	$(UVPY) pytest src/tests -m unit -v -n auto --cov=src/py_identity_model --cov-report=term-missing --cov-report=html --cov-fail-under=80 --ignore=src/tests/benchmarks -p no:benchmark

.PHONY: test-integration-local
test-integration-local: ## Run integration tests against local provider
	$(UVPY) pytest src/tests -m integration --env-file=../.env.local -v -n auto -p no:benchmark

.PHONY: test-integration-ory
test-integration-ory: ## Run integration tests against Ory
	$(UVPY) pytest src/tests -m integration -v -n auto -p no:benchmark

.PHONY: test-integration-descope
test-integration-descope: ## Run integration tests against Descope
	@echo "Running integration tests against Descope..."
	$(UVPY) pytest src/tests -m integration $(if $(wildcard .env.descope),--env-file=../.env.descope) -v -n auto -p no:benchmark

# ── Docker stack isolation (per worktree) ───────────────────────────
# Each checkout gets its own compose projects, so a `down` in one worktree
# never touches another's containers. IM_STACK defaults to a hash of the
# checkout path; COMPOSE_PROJECT_NAME (or IM_STACK) overrides the stem.
# Host ports are today's defaults plus IM_PORT_OFFSET (0 by default, a
# number, or `auto` for a multiple of 100 derived from the checkout path).
# Each IM_*_PORT can also be set on its own. Targets refuse to start when a
# port is published by another project's container
# (tools/compose-port-preflight.sh).
IM_PATH_HASH := $(shell printf '%s' '$(CURDIR)' | sha256sum | cut -c1-8)
IM_STACK ?= $(or $(COMPOSE_PROJECT_NAME),im-$(IM_PATH_HASH))
INFRA_PROJECT ?= $(IM_STACK)-infra
CONFORMANCE_PROJECT ?= $(IM_STACK)-conformance
IM_PORT_OFFSET ?= 0
ifeq ($(IM_PORT_OFFSET),auto)
override IM_PORT_OFFSET := $(shell echo $$(( 0x$(IM_PATH_HASH) % 90 * 100 + 100 )))
endif
# name=default host port. Offsets that are multiples of 100 never make two of
# these collide.
IM_DEFAULT_PORTS := IM_NODE_OIDC_PORT=9010 IM_NODE_OIDC_TLS_PORT=9011 \
	IM_IDENTITYSERVER_PORT=9001 \
	IM_KEYCLOAK_PORT=8080 IM_ZITADEL_PORT=9020 IM_CONF_SUITE_PORT=8443 \
	IM_CONF_MTLS_PORT=8444 IM_CONF_RP_PORT=8888 IM_CONF_RP_FASTAPI_PORT=8889
$(foreach p,$(IM_DEFAULT_PORTS),$(eval $(firstword $(subst =, ,$(p))) ?= $(shell expr $(lastword $(subst =, ,$(p))) + $(IM_PORT_OFFSET))))
# Compose interpolates these into published ports and issuer URLs; tests read
# them (with the same defaults) to find the fixtures.
export $(foreach p,$(IM_DEFAULT_PORTS),$(firstword $(subst =, ,$(p))))
COMPOSE_PREFLIGHT := tools/compose-port-preflight.sh

.PHONY: stack-info
stack-info: ## Show this checkout's compose project names and host ports
	@echo "INFRA_PROJECT=$(INFRA_PROJECT)"
	@echo "CONFORMANCE_PROJECT=$(CONFORMANCE_PROJECT)"
	@echo "IM_PORT_OFFSET=$(IM_PORT_OFFSET)"
	@$(foreach p,$(IM_DEFAULT_PORTS),echo "$(firstword $(subst =, ,$(p)))=$($(firstword $(subst =, ,$(p))))";)

# ── Shared IdP fixtures (infra/) ─────────────────────────────────────
# One compose file serves every language suite; targets start only the
# provider(s) they need. See infra/README.md.
INFRA_COMPOSE := docker compose -p $(INFRA_PROJECT) -f infra/docker-compose.yml
# Host port each startable infra service publishes (for the preflight).
INFRA_PORT_node-oidc-provider = $(IM_NODE_OIDC_PORT) $(IM_NODE_OIDC_TLS_PORT)
INFRA_PORT_identityserver = $(IM_IDENTITYSERVER_PORT)
INFRA_PORT_keycloak = $(IM_KEYCLOAK_PORT)
INFRA_PORT_zitadel-setup = $(IM_ZITADEL_PORT)
# $(call infra_up,<service>...): preflight the services' ports, then start them.
infra_up = $(COMPOSE_PREFLIGHT) $(INFRA_PROJECT) $(foreach s,$(1),$(INFRA_PORT_$(s))) && \
	$(INFRA_COMPOSE) up -d --build --wait $(1)
# The local fixtures can't mint an already-expired token, so their suites
# leave out the tests that need one. Ory and Descope run everything.
LOCAL_FIXTURE_TESTS := -m "integration and not expired_token"

.PHONY: test-infra-vectors
test-infra-vectors: ## Test the shared canned HTTP vector routes (Node 22+)
	cd infra/node-oidc-provider && npm ci && npm test

.PHONY: infra-up
infra-up: ## Start the Go/Rust default provider pair (node-oidc + IdentityServer)
	$(call infra_up,node-oidc-provider identityserver)

.PHONY: infra-down
infra-down: ## Stop all infra/ fixture providers
	$(INFRA_COMPOSE) down

.PHONY: test-integration-node-oidc
test-integration-node-oidc: ## Run integration tests against node-oidc-provider
	@echo "Starting node-oidc-provider fixture..."
	$(call infra_up,node-oidc-provider)
	@echo "Running integration tests against node-oidc-provider..."
	$(UVPY) pytest src/tests $(LOCAL_FIXTURE_TESTS) --env-file=../.env.node-oidc -v || \
		($(INFRA_COMPOSE) down && exit 1)
	@echo "Running spec HTTP vectors against the node-oidc vector routes..."
	$(UVPY) pytest src/tests/spec_vectors -v || \
		($(INFRA_COMPOSE) down && exit 1)
	$(INFRA_COMPOSE) down

.PHONY: test-integration-keycloak
test-integration-keycloak: ## Run integration tests against Keycloak
	@echo "Starting Keycloak fixture..."
	$(call infra_up,keycloak)
	@echo "Running integration tests against Keycloak..."
	$(UVPY) pytest src/tests $(LOCAL_FIXTURE_TESTS) --env-file=../.env.keycloak -v || \
		($(INFRA_COMPOSE) down && exit 1)
	$(INFRA_COMPOSE) down

.PHONY: test-integration-zitadel
test-integration-zitadel: ## Run integration tests against Zitadel
	@echo "Starting Zitadel fixture..."
	$(call infra_up,zitadel-setup)
	@# Zitadel generates client IDs and secrets, so the profile is copied out
	@# of the provisioner rather than committed.
	$(INFRA_COMPOSE) cp zitadel-setup:/out/.env.zitadel .env.zitadel || \
		($(INFRA_COMPOSE) down && exit 1)
	@echo "Running integration tests against Zitadel..."
	$(UVPY) pytest src/tests $(LOCAL_FIXTURE_TESTS) --env-file=../.env.zitadel -v || \
		($(INFRA_COMPOSE) down && exit 1)
	$(INFRA_COMPOSE) down

.PHONY: lint-go
lint-go: ## go vet + golangci-lint (go/.golangci.yml; same pinned version as CI)
	cd go && go vet ./...
	cd go && go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0 run ./...

.PHONY: test-unit-go
# The contract gate (go/internal/contract) reads ../spec/*.json, outside the
# module, which Go's test cache never rechecks: run it uncached so a spec-only
# edit is tested.
test-unit-go: ## Race-enabled unit tests for the Go library
	cd go && go test -race ./...
	cd go && go test -race -count=1 ./internal/contract/

.PHONY: vuln-go
vuln-go: ## Reachability-aware vuln scan of the Go module (govulncheck)
	cd go && govulncheck ./...

.PHONY: test-integration-go
test-integration-go: ## Run Go integration tests against node-oidc (defaults) + IdentityServer profile
	@echo "Starting node-oidc-provider + IdentityServer fixtures..."
	$(call infra_up,node-oidc-provider identityserver)
	@echo "Running Go integration tests (node-oidc default profile)..."
	(cd go && go test -v -tags=integration -count=1 ./...) || \
		($(INFRA_COMPOSE) down && exit 1)
	@echo "Running Go integration tests (IdentityServer profile)..."
	set -a && . ./.env.identityserver && set +a && (cd go && go test -v -tags=integration -count=1 ./...) || \
		($(INFRA_COMPOSE) down && exit 1)
	$(INFRA_COMPOSE) down

.PHONY: lint-rust
lint-rust: ## rustfmt check + clippy (warnings as errors) for the Rust library
	cd rust && cargo fmt --all --check
	cd rust && cargo clippy --all-targets --all-features -- -D warnings

.PHONY: test-unit-rust
test-unit-rust: ## Unit tests for the Rust library (live tests stay #[ignore]-gated)
	cd rust && cargo test

.PHONY: audit-rust
audit-rust: ## Supply-chain scan of the Rust crate (cargo-deny: advisories/licenses/bans/sources)
	cd rust && cargo deny check

.PHONY: test-integration-rust
test-integration-rust: ## Run Rust live integration tests (#[ignore]-gated) against node-oidc
	@echo "Starting node-oidc-provider fixture..."
	$(call infra_up,node-oidc-provider)
	@echo "Running Rust live integration tests..."
	@# This target boots the fixture and sources the profile, so a missing
	@# prerequisite (unsourced profile, missing client creds, provider without
	@# the endpoint) is always a bug: fail_live_prerequisite panics.
	set -a && . ./.env.node-oidc && set +a && \
		(cd rust && cargo test -- --ignored) || \
		($(INFRA_COMPOSE) down && exit 1)
	$(INFRA_COMPOSE) down

.PHONY: test-harness-rs
test-harness-rs: ## Boot the RS (uvicorn) against node-oidc and run the TH-1.2 real-HTTP proof
	@echo "Starting node-oidc-provider fixture..."
	$(call infra_up,node-oidc-provider)
	@echo "Booting fastapi-identity-model RS under uvicorn (real HTTP)..."
	$(UVPY) pytest src/tests/integration/test_rs_boot.py src/tests/integration/test_rs_dpop_live.py -m integration --env-file=../.env.node-oidc -v || \
		($(INFRA_COMPOSE) down && exit 1)
	$(INFRA_COMPOSE) down

.PHONY: test-harness-matrix
test-harness-matrix: ## Run the TH-1.3 token correctness matrix (mock-OP forged corpus + node-oidc leg) through the booted RS
	@echo "Starting node-oidc-provider fixture..."
	$(call infra_up,node-oidc-provider)
	@echo "Running the correctness matrix through the booted RS (real HTTP)..."
	$(UVPY) pytest src/tests/integration/test_correctness_matrix.py -m integration --env-file=../.env.node-oidc -v || \
		($(INFRA_COMPOSE) down && exit 1)
	$(INFRA_COMPOSE) down

.PHONY: test-harness-ws
test-harness-ws: ## Run the WebSocket auth + exact-exclusion correctness matrix (#598/#600) through the booted RS — real uvicorn + websockets client, self-contained (no Docker)
	@echo "Running the WebSocket auth + exact-exclusion correctness matrix (real handshake)..."
	$(UVPY) pytest src/tests/integration/test_ws_correctness.py -m integration -p no:benchmark -v

.PHONY: test-harness-cross-issuer
test-harness-cross-issuer: ## Real cross-issuer proof: a token from one Docker IdP (node-oidc/Keycloak) is rejected by an RS trusting the other
	@echo "Starting node-oidc + Keycloak fixtures side by side..."
	$(call infra_up,node-oidc-provider keycloak)
	@echo "Cross-presenting real tokens across issuers through the booted RS..."
	$(UVPY) pytest src/tests/integration/test_cross_issuer_real_idps.py -m integration -v || \
		($(INFRA_COMPOSE) down; exit 1)
	$(INFRA_COMPOSE) down

.PHONY: test-harness-load
test-harness-load: ## Run the TH-1.5 CI-short load profile (real Locust vs the booted RS + mock OP)
	@echo "Driving the CI-short Locust profile through the booted RS (real HTTP)..."
	$(UVPY) --group load pytest src/tests/load/test_load_ci_short.py \
		-m integration -p no:benchmark -v

.PHONY: test-harness-load-nightly
test-harness-load-nightly: ## (nightly) Long TTL-rollover / LRU-thrash / RSS-FD soak profile (S4/S7/S11/S12)
	@echo "Driving the NIGHTLY soak profile (design §4 S4/S7/S11/S12) through the booted RS..."
	$(UVPY) --group load pytest src/tests/load/test_load_nightly.py \
		-m integration -p no:benchmark -v

.PHONY: test-harness-load-capacity
test-harness-load-capacity: ## (TH-4) Open-model ramp-to-breakpoint: find the goodput knee (C1/C2)
	@echo "Ramping arrival rate to the goodput knee (co-located = directional numbers)..."
	$(UVPY) --group load pytest src/tests/load/test_load_capacity.py \
		-m integration -p no:benchmark -v

.PHONY: test-benchmark
test-benchmark: ## Run benchmarks
	$(UVPY) pytest src/tests/benchmarks -v --benchmark-only --benchmark-sort=name

.PHONY: test-examples
test-examples: ## Run example integration tests (Docker)
	@echo "Running example integration tests..."
	cd py/examples && ./run-tests.sh

.PHONY: test-all
test-all: test test-examples ## Run all tests including examples

# ── repo tooling ─────────────────────────────────────────────────────
# Drivers under tools/ are repo infrastructure, not library code: they gate or
# release the repo and ship in no package. Their tests therefore live in
# tools/tests/ and run here, NOT in py/src/tests — that suite and its 80%
# coverage gate belong to the published py-identity-model package, and a
# release-pipeline bug must not surface as a library unit-test failure. Same
# split as conformance/tests (see conformance-test-harness).

.PHONY: test-tools
test-tools: ## Typecheck + test the repo-tooling drivers under tools/ — outside the library suite
	$(UVROOT) $(PSR_TOOLING) pyrefly check tools
	$(UVROOT) $(PSR_TOOLING) pytest tools/tests/ -v

# ── fastapi-identity-model package ───────────────────────────────────

.PHONY: test-fastapi
test-fastapi: ## Unit-test the fastapi-identity-model package (80% coverage)
	$(UVPY) pytest packages/fastapi-identity-model/tests -v -n auto -p no:benchmark \
		--cov=fastapi_identity_model --cov-report=term-missing --cov-fail-under=80

.PHONY: build-fastapi
build-fastapi: ## Build the fastapi-identity-model wheel + sdist
	cd py && uv build --package fastapi-identity-model

# ── Security gate ────────────────────────────────────────────────────

.PHONY: publish-parity
publish-parity: ## CONS-2.5: prove the /py build packages byte-for-byte vs the latest PyPI release
	$(UVROOT) python tools/publish_parity.py --package py-identity-model
	# rp.py/ws.py renamed in #1146; delete these once a baseline without them is published.
	$(UVROOT) python tools/publish_parity.py --package fastapi-identity-model \
		--allow-dropped fastapi_identity_model/rp.py \
		--allow-dropped fastapi_identity_model/ws.py

.PHONY: mutation-security
mutation-security: ## Mutation-test changed security modules vs BASE (Epic 19 G.1)
	$(UVPY) python ../tools/mutation_security.py

# The native drivers are stdlib-only Python on purpose, so the Go/Rust CI jobs
# need no uv/venv setup — plain python3 suffices.
.PHONY: mutation-security-go
mutation-security-go: ## Diff-scoped Go mutation gate vs BASE (#638; needs gremlins in PATH)
	python3 tools/mutation_security_native.py go

.PHONY: mutation-security-rust
mutation-security-rust: ## Diff-scoped Rust mutation gate vs BASE (#638; needs cargo-mutants)
	python3 tools/mutation_security_native.py rust

.PHONY: security-gate
security-gate: mutation-security ## Aggregate mechanical security gate (Epic 19 G.5)

# ── Pre-push ────────────────────────────────────────────────────────

.PHONY: pre-push
pre-push: lint test-integration-node-oidc test-integration-keycloak test-integration-zitadel test-integration-go test-integration-rust conformance-test-harness test-examples ## Full local validation before push

# ── Docs ─────────────────────────────────────────────────────────────

.PHONY: docs-serve
docs-serve: ## Serve mkdocs documentation locally
	$(UVROOT) --group docs mkdocs serve

.PHONY: docs-build
docs-build: ## Build mkdocs documentation
	$(UVROOT) --group docs mkdocs build --strict

# ── Utilities ────────────────────────────────────────────────────────

.PHONY: provider-matrix
provider-matrix: ## Show provider capability matrix from discovery documents
	$(UVROOT) python py/src/tests/harness/provider_matrix.py

.PHONY: generate-token
generate-token: ## Generate a sample JWT token
	$(UVPY) python examples/generate_token.py

.PHONY: ci-setup
ci-setup: ## CI environment setup (uv is provided by astral-sh/setup-uv)
	cd py && uv venv && uv sync --all-packages

# ── Conformance ──────────────────────────────────────────────────────

CONFORMANCE_COMPOSE := docker compose -p $(CONFORMANCE_PROJECT) -f conformance/docker-compose.yml
CONFORMANCE_SUITE_URL = https://localhost.emobix.co.uk:$(IM_CONF_SUITE_PORT)
CONFORMANCE_RP_URL = http://localhost:$(IM_CONF_RP_PORT)
CONFORMANCE_RP_FASTAPI_URL = http://localhost:$(IM_CONF_RP_FASTAPI_PORT)
# Local-suite runner flags: the suite and RP at this checkout's ports.
LOCAL_SUITE := --suite-url "$(CONFORMANCE_SUITE_URL)"

.PHONY: conformance-build
conformance-build: ## Build conformance suite containers
	$(CONFORMANCE_COMPOSE) build

.PHONY: conformance-up
conformance-up: ## Start conformance suite and RP harness
	$(COMPOSE_PREFLIGHT) $(CONFORMANCE_PROJECT) $(IM_CONF_SUITE_PORT) $(IM_CONF_MTLS_PORT) $(IM_CONF_RP_PORT) $(IM_CONF_RP_FASTAPI_PORT)
	$(CONFORMANCE_COMPOSE) up -d --build --wait
	@# docker --wait only checks container healthchecks; the conformance suite's
	@# TLS listener and the RP harness's /health endpoint can still be cold for
	@# several seconds after that. Poll them at the application level to match
	@# the readiness gate CI applies (.github/workflows/conformance.yml) so
	@# `make conformance-test` is not flaky from a cold start.
	@echo "Waiting for conformance suite at $(CONFORMANCE_SUITE_URL)..."
	@for i in $$(seq 1 60); do \
	  HTTP_CODE=$$(curl -sk -o /dev/null -w '%{http_code}' $(CONFORMANCE_SUITE_URL)/ || echo 000); \
	  if [ "$$HTTP_CODE" -ge 200 ] 2>/dev/null && [ "$$HTTP_CODE" -lt 400 ] 2>/dev/null; then \
	    echo "Conformance suite is ready (HTTP $$HTTP_CODE)"; \
	    break; \
	  fi; \
	  if [ "$$i" -eq 60 ]; then \
	    echo "Timed out waiting for conformance suite"; \
	    $(CONFORMANCE_COMPOSE) logs server; \
	    exit 1; \
	  fi; \
	  sleep 5; \
	done
	@echo "Waiting for RP harness at $(CONFORMANCE_RP_URL)/health..."
	@for i in $$(seq 1 30); do \
	  if curl -sf $(CONFORMANCE_RP_URL)/health > /dev/null 2>&1; then \
	    echo "RP harness is ready"; \
	    break; \
	  fi; \
	  if [ "$$i" -eq 30 ]; then \
	    echo "Timed out waiting for RP harness"; \
	    $(CONFORMANCE_COMPOSE) logs rp; \
	    exit 1; \
	  fi; \
	  sleep 2; \
	done
	@echo "Waiting for fastapi RP harness at $(CONFORMANCE_RP_FASTAPI_URL)/health..."
	@for i in $$(seq 1 30); do \
	  if curl -sf $(CONFORMANCE_RP_FASTAPI_URL)/health > /dev/null 2>&1; then \
	    echo "fastapi RP harness is ready"; \
	    break; \
	  fi; \
	  if [ "$$i" -eq 30 ]; then \
	    echo "Timed out waiting for fastapi RP harness"; \
	    $(CONFORMANCE_COMPOSE) logs rp-fastapi; \
	    exit 1; \
	  fi; \
	  sleep 2; \
	done

.PHONY: conformance-down
conformance-down: ## Tear down conformance suite
	$(CONFORMANCE_COMPOSE) down -v

# RP harness `make conformance-test` drives: py (default), go or rust. A go/rust
# harness adds only its own files: the overlay
# conformance/docker-compose.$(HARNESS).yml (service rp-$(HARNESS)) and
# conformance/configs/$(HARNESS)-<plan>.json (which carry the harness's rp_url).
# For go/rust, PLANS (space-separated) picks plans; unset, every plan with a
# conformance/configs/$(HARNESS)-<plan>.json runs. On a hosted suite the
# Dynamic and logout plans also need RP_PUBLIC_URL.
# See conformance/adding-conformance-profiles.md, "Adding a harness".
HARNESS ?= py
PLANS ?=
export PLANS RP_PUBLIC_URL
HARNESS_COMPOSE = $(CONFORMANCE_COMPOSE) -f conformance/docker-compose.$(HARNESS).yml

.PHONY: conformance-test
conformance-test: $(if $(filter py,$(HARNESS)),$(if $(HOSTED),,conformance-up)) ## Run conformance tests (HARNESS=py|go|rust, default py; HOSTED=1 for hosted suite)
ifeq ($(HARNESS),py)
	@if [ -n "$$PLANS" ]; then echo "PLANS is for HARNESS=go|rust; the py harness runs basic-rp config-rp form-post-basic-rp, plus refresh-token-rp comprehensive-rp comprehensive-form-post-rp comprehensive-mtls-rp config-client-secret-post-rp config-private-key-jwt-rp config-tls-client-auth-rp config-self-signed-tls-client-auth-rp on the local suite only (Dynamic/logout: make conformance-test-dynamic-logout)"; exit 1; fi
ifdef HOSTED
	@# The other plans are local-suite only: their hosted runs are not wired yet.
	$(UVCONF) python conformance/run_tests.py --plan basic-rp --suite-url "$(CONFORMANCE_SERVER)" --output conformance/results/hosted/basic-rp-latest.json --export-zip conformance/results/hosted/basic-rp-export.zip --rp-logs-zip conformance/results/hosted/basic-rp-rp-logs.zip --publish "$(or $(PUBLISH),none)" --verbose
	$(UVCONF) python conformance/run_tests.py --plan config-rp --suite-url "$(CONFORMANCE_SERVER)" --output conformance/results/hosted/config-rp-latest.json --export-zip conformance/results/hosted/config-rp-export.zip --rp-logs-zip conformance/results/hosted/config-rp-rp-logs.zip --publish "$(or $(PUBLISH),none)" --verbose
	$(UVCONF) python conformance/run_tests.py --plan form-post-basic-rp --suite-url "$(CONFORMANCE_SERVER)" --output conformance/results/hosted/form-post-basic-rp-latest.json --export-zip conformance/results/hosted/form-post-basic-rp-export.zip --rp-logs-zip conformance/results/hosted/form-post-basic-rp-rp-logs.zip --publish "$(or $(PUBLISH),none)" --verbose
	@echo "Hosted conformance tests complete. Results in conformance/results/hosted/"
else
	$(UVCONF) python conformance/run_tests.py --plan basic-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_URL)" --output conformance/results/basic-rp-latest.json --verbose
	$(UVCONF) python conformance/run_tests.py --plan config-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_URL)" --output conformance/results/config-rp-latest.json --verbose
	$(UVCONF) python conformance/run_tests.py --plan form-post-basic-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_URL)" --output conformance/results/form-post-basic-rp-latest.json --verbose
	$(UVCONF) python conformance/run_tests.py --plan refresh-token-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_URL)" --output conformance/results/refresh-token-rp-latest.json --verbose
	$(UVCONF) python conformance/run_tests.py --plan comprehensive-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_URL)" --output conformance/results/comprehensive-rp-latest.json --verbose
	$(UVCONF) python conformance/run_tests.py --plan comprehensive-form-post-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_URL)" --output conformance/results/comprehensive-form-post-rp-latest.json --verbose
	$(UVCONF) python conformance/run_tests.py --plan comprehensive-mtls-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_URL)" --output conformance/results/comprehensive-mtls-rp-latest.json --verbose
	$(UVCONF) python conformance/run_tests.py --plan config-client-secret-post-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_URL)" --output conformance/results/config-client-secret-post-rp-latest.json --verbose
	$(UVCONF) python conformance/run_tests.py --plan config-private-key-jwt-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_URL)" --output conformance/results/config-private-key-jwt-rp-latest.json --verbose
	$(UVCONF) python conformance/run_tests.py --plan config-tls-client-auth-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_URL)" --output conformance/results/config-tls-client-auth-rp-latest.json --verbose
	$(UVCONF) python conformance/run_tests.py --plan config-self-signed-tls-client-auth-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_URL)" --output conformance/results/config-self-signed-tls-client-auth-rp-latest.json --verbose
	@echo "Conformance tests complete. Results in conformance/results/"
endif
else
	@case "$(HARNESS)" in go|rust) ;; *) echo "HARNESS must be py, go or rust (got '$(HARNESS)')"; exit 1;; esac
	@test -f conformance/docker-compose.$(HARNESS).yml || { echo "conformance/docker-compose.$(HARNESS).yml does not exist"; exit 1; }
	@# The overlay bind-mounts this dir as the harness's RP_LOG_DIR; create it as
	@# the invoking user so docker does not create it root-owned.
	mkdir -p conformance/results/hosted/rp-logs/$(HARNESS)
ifdef HOSTED
	$(HARNESS_COMPOSE) up -d --build --no-deps rp-$(HARNESS)
else
	$(COMPOSE_PREFLIGHT) $(CONFORMANCE_PROJECT) $(IM_CONF_SUITE_PORT) $(IM_CONF_MTLS_PORT)
	$(HARNESS_COMPOSE) up -d --build --wait nginx rp-$(HARNESS)
	@echo "Waiting for conformance suite at $(CONFORMANCE_SUITE_URL)..."
	@for i in $$(seq 1 60); do \
	  HTTP_CODE=$$(curl -sk -o /dev/null -w '%{http_code}' $(CONFORMANCE_SUITE_URL)/ || echo 000); \
	  if [ "$$HTTP_CODE" -ge 200 ] 2>/dev/null && [ "$$HTTP_CODE" -lt 400 ] 2>/dev/null; then \
	    echo "Conformance suite is ready (HTTP $$HTTP_CODE)"; \
	    break; \
	  fi; \
	  if [ "$$i" -eq 60 ]; then \
	    echo "Timed out waiting for conformance suite"; \
	    $(HARNESS_COMPOSE) logs server; \
	    exit 1; \
	  fi; \
	  sleep 5; \
	done
endif
	@urls=$$($(UVROOT) python conformance/run_tests.py --harness $(HARNESS) --resolve-plans "$$PLANS" --print-rp-urls \
	    $(if $(HOSTED),--suite-url "$(CONFORMANCE_SERVER)") $${RP_PUBLIC_URL:+--rp-public-url "$$RP_PUBLIC_URL"}) || exit 1; \
	for RP_URL in $$urls; do \
	echo "Waiting for $(HARNESS) RP harness at $$RP_URL/health..."; \
	for i in $$(seq 1 60); do \
	  if curl -sf "$$RP_URL/health" > /dev/null 2>&1; then \
	    echo "$(HARNESS) RP harness is ready"; \
	    break; \
	  fi; \
	  if [ "$$i" -eq 60 ]; then \
	    echo "Timed out waiting for $(HARNESS) RP harness"; \
	    $(HARNESS_COMPOSE) logs rp-$(HARNESS); \
	    exit 1; \
	  fi; \
	  sleep 2; \
	done; \
	done
	@plans=$$($(UVROOT) python conformance/run_tests.py --harness $(HARNESS) --resolve-plans "$$PLANS" \
	    $(if $(HOSTED),--suite-url "$(CONFORMANCE_SERVER)") $${RP_PUBLIC_URL:+--rp-public-url "$$RP_PUBLIC_URL"}) || exit 1; \
	echo "$(HARNESS) harness plans: $$plans"; \
	status=0; for plan in $$plans; do \
	  $(UVROOT) python conformance/run_tests.py --harness $(HARNESS) --plan $$plan \
	    $(if $(HOSTED),--suite-url "$(CONFORMANCE_SERVER)" --export-zip conformance/results/hosted/$(HARNESS)-$$plan-export.zip --rp-logs-zip conformance/results/hosted/$(HARNESS)-$$plan-rp-logs.zip --publish "$(or $(PUBLISH),none)",$(LOCAL_SUITE)) \
	    $${RP_PUBLIC_URL:+--rp-public-url "$$RP_PUBLIC_URL"} \
	    --verbose || status=1; \
	done; exit $$status
endif

.PHONY: conformance-test-fastapi
conformance-test-fastapi: conformance-up ## Run fastapi-identity-model package regression against the local suite
	$(UVCONF) python conformance/run_tests.py --plan fastapi-basic-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_FASTAPI_URL)" --output conformance/results/fastapi-basic-rp-latest.json --verbose
	$(UVCONF) python conformance/run_tests.py --plan fastapi-config-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_FASTAPI_URL)" --output conformance/results/fastapi-config-rp-latest.json --verbose
	$(UVCONF) python conformance/run_tests.py --plan fastapi-form-post-basic-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_FASTAPI_URL)" --output conformance/results/fastapi-form-post-basic-rp-latest.json --verbose
	@echo "fastapi-identity-model conformance regression complete. Results in conformance/results/"

.PHONY: conformance-test-dynamic-logout
# HOSTED=1 needs RP_PUBLIC_URL: in these plans the hosted OP calls the RP
# server-to-server, and the RP harness (started by you on :8888) must run with
# RP_INTERNAL_BASE_URL set to that same URL. See conformance/README.md.
conformance-test-dynamic-logout: $(if $(HOSTED),,conformance-up) ## Run the Dynamic RP and logout RP plans (HOSTED=1 RP_PUBLIC_URL=... for hosted suite)
ifdef HOSTED
	$(UVROOT) python conformance/run_tests.py --plan dynamic-rp --suite-url "$(CONFORMANCE_SERVER)" --rp-public-url "$(RP_PUBLIC_URL)" --output conformance/results/hosted/dynamic-rp-latest.json --export-zip conformance/results/hosted/dynamic-rp-export.zip --rp-logs-zip conformance/results/hosted/dynamic-rp-rp-logs.zip --publish "$(or $(PUBLISH),none)" --verbose
	$(UVROOT) python conformance/run_tests.py --plan rpinitiated-logout-rp --suite-url "$(CONFORMANCE_SERVER)" --rp-public-url "$(RP_PUBLIC_URL)" --output conformance/results/hosted/rpinitiated-logout-rp-latest.json --export-zip conformance/results/hosted/rpinitiated-logout-rp-export.zip --rp-logs-zip conformance/results/hosted/rpinitiated-logout-rp-rp-logs.zip --publish "$(or $(PUBLISH),none)" --verbose
	$(UVROOT) python conformance/run_tests.py --plan backchannel-logout-rp --suite-url "$(CONFORMANCE_SERVER)" --rp-public-url "$(RP_PUBLIC_URL)" --output conformance/results/hosted/backchannel-logout-rp-latest.json --export-zip conformance/results/hosted/backchannel-logout-rp-export.zip --rp-logs-zip conformance/results/hosted/backchannel-logout-rp-rp-logs.zip --publish "$(or $(PUBLISH),none)" --verbose
	@echo "Hosted dynamic and logout conformance tests complete. Results in conformance/results/hosted/"
else
	$(UVROOT) python conformance/run_tests.py --plan dynamic-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_URL)" --output conformance/results/dynamic-rp-latest.json --verbose
	$(UVROOT) python conformance/run_tests.py --plan rpinitiated-logout-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_URL)" --output conformance/results/rpinitiated-logout-rp-latest.json --verbose
	$(UVROOT) python conformance/run_tests.py --plan backchannel-logout-rp $(LOCAL_SUITE) --rp-url "$(CONFORMANCE_RP_URL)" --output conformance/results/backchannel-logout-rp-latest.json --verbose
	@echo "Dynamic and logout conformance tests complete. Results in conformance/results/"
endif

.PHONY: conformance-test-harness
conformance-test-harness: ## Run conformance harness unit tests (parser + callback)
	$(UVCONF) pytest conformance/tests/ -v

.PHONY: conformance-token
conformance-token: ## Rotate the OIDF API token into the repository secret
ifeq ($(ACTION),show)
	@echo "ACTION=show is gone: it printed the token, which 4728e4b removed on" >&2
	@echo "purpose — this script never writes the token to console or disk." >&2
	@echo "Run without ACTION to rotate; the value goes straight to the secret." >&2
	@exit 1
else ifeq ($(ACTION),env)
	@echo "ACTION=env is gone: it read the token back from HCP Vault Secrets," >&2
	@echo "which HashiCorp end-of-lifed. GitHub secrets cannot be read back at" >&2
	@echo "all, so nothing can hand you the current token — not this target, and" >&2
	@echo "not ACTION=show, which is gone for printing it. Run without ACTION to" >&2
	@echo "rotate; if you need a local copy, mint your own token in the suite UI." >&2
	@exit 1
else
	@echo "Launching browser for certification.openid.net login..."
	@echo "First run: sign in via Google/GitLab in the browser window."
	@echo "Subsequent runs: session is cached in ~/.cache/py-identity-model/playwright-profile/"
	$(UVROOT) conformance/scripts/rotate_conformance_token.py
endif

# ── Help ─────────────────────────────────────────────────────────────

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-30s\033[0m %s\n", $$1, $$2}'
