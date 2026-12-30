# `shasum` ships with macOS and the Ubuntu runners; GNU `sha256sum` reads the same file format.
SHASUM ?= shasum -a 256

CONTRACT_DIR := contract
CHECKSUMS := $(CONTRACT_DIR)/SHA256SUMS
HUB_COMMIT_FILE := $(CONTRACT_DIR)/HUB_COMMIT

# A checkout of the hub, and optionally a commit in it.
# Without HUB_REF the working tree of the checkout is copied as is.
HUB ?= ../openapi
HUB_REF ?=

.PHONY: contract-verify contract-refresh

contract-verify:
	@cd $(CONTRACT_DIR) && $(SHASUM) --check --strict --quiet SHA256SUMS \
		|| { echo "contract: checksum mismatch in $(CHECKSUMS); run 'make contract-refresh' in a reviewed pull request" >&2; exit 1; }

# Deletes nothing: a file that left the hub stays here, and `pnpm test` names it.
contract-refresh:
	@git -C "$(HUB)" rev-parse --git-dir >/dev/null 2>&1 || { echo "contract-refresh: $(HUB) is not a git checkout of the hub" >&2; exit 1; }
	@set -e; hub="$(HUB)"; ref="$(HUB_REF)"; here="$(CURDIR)/$(CONTRACT_DIR)"; \
		if [ -n "$$ref" ]; then files=$$(git -C "$$hub" ls-tree -r --name-only "$$ref" auth | LC_ALL=C sort); \
		else files=$$(cd "$$hub" && find auth -type f ! -name .DS_Store | LC_ALL=C sort); fi; \
		test -n "$$files" || { echo "contract-refresh: no auth/ in the hub" >&2; exit 1; }; \
		for f in $$files; do \
			mkdir -p "$$here/$$(dirname "$$f")"; \
			if [ -n "$$ref" ]; then git -C "$$hub" show "$$ref:$$f" > "$$here/$$f"; \
			else cp "$$hub/$$f" "$$here/$$f"; fi; \
		done; \
		commit=$$(git -C "$$hub" rev-parse "$${ref:-HEAD}^{commit}"); \
		if [ -z "$$ref" ] && [ -n "$$(git -C "$$hub" status --porcelain -- auth)" ]; then commit="$$commit-dirty"; fi; \
		echo "$$commit" > $(HUB_COMMIT_FILE); \
		cd "$$here" && $(SHASUM) $$files > SHA256SUMS
	@echo "contract: vendored from $(HUB) at $$(cat $(HUB_COMMIT_FILE))"
