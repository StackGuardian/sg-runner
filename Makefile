# main.sh test harness — see test/README.md for the contract.
# bats-core and its helper libs are vendored as git submodules under test/lib/;
# nothing is installed at runtime. Run `git submodule update --init --recursive`
# after a fresh clone.

BATS  := ./test/lib/bats-core/bin/bats
TIERS := test/unit test/smoke

.DEFAULT_GOAL := help

.PHONY: help test test-unit test-smoke test-logs test-logs-list test-logs-check test-e2e e2e-up e2e-ssh e2e-run e2e-fetch e2e-down lint

help: ## List the available targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "} {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

test: ## Run every tier (unit + smoke), scoped to the tier dirs
	$(BATS) --recursive $(TIERS)

test-unit: ## Run the unit tier (pure functions, no I/O)
	$(BATS) --recursive test/unit

test-smoke: ## Run the smoke tier (subprocess CLI-contract)
	$(BATS) --recursive test/smoke

test-logs: ## Replay every logging scenario per render mode (MODE=tty|plain|debug SCENARIO=<name> QUIET=1 PAUSE=1 SHOW_LOG=1)
	@bash test/demo/logs.sh

test-logs-list: ## List the scenarios test-logs can replay
	@bash test/demo/logs.sh --list

test-logs-check: ## CI check: replay every scenario, assert exit codes and no leaked secrets
	@bash test/demo/logs.sh --check

test-e2e: ## Real-host check: run as root on a disposable Linux runner (see test/README.md)
	@bash test/e2e/runner-check.sh

E2E_INFRA := test/e2e/infra

e2e-up: ## Create a throwaway EC2 host for test-e2e (E2E_TOFU_ARGS=<extra tofu arguments>)
	tofu -chdir=$(E2E_INFRA) init -input=false
	tofu -chdir=$(E2E_INFRA) apply -var "git_ref=$$(git branch --show-current)" $(E2E_TOFU_ARGS)

e2e-ssh: ## Open a shell on the throwaway host
	@bash $(E2E_INFRA)/connect.sh ssh

e2e-run: ## Run the real-host check on the throwaway host (needs SG_ORG and SG_RUNNER_GROUP)
	@bash $(E2E_INFRA)/connect.sh run

e2e-fetch: ## Copy the newest results from the throwaway host to test/e2e/results/
	@bash $(E2E_INFRA)/connect.sh fetch

e2e-down: ## Delete the throwaway host (E2E_TOFU_ARGS=<extra tofu arguments>)
	tofu -chdir=$(E2E_INFRA) destroy $(E2E_TOFU_ARGS)

SHELL_SOURCES := main.sh test/mocks/bin/* test/helpers/*.bash test/demo/*.sh test/e2e/*.sh test/e2e/infra/*.sh

lint: ## shellcheck correctness + modern-idiom gate (config in .shellcheckrc)
	# General correctness (warnings and up); SC2034 is disabled in .shellcheckrc.
	shellcheck --severity=warning main.sh
	shellcheck test/mocks/bin/*
	shellcheck test/helpers/*.bash
	shellcheck test/demo/*.sh
	shellcheck test/e2e/*.sh
	shellcheck test/e2e/infra/*.sh
	# Idiom gate: enforce [[ ]] over [ ] (SC2292) and command substitution over
	# backticks (SC2006) across every shell source, regardless of severity.
	shellcheck --include=SC2292,SC2006 $(SHELL_SOURCES)
