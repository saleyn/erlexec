# See LICENSE for licensing information.

VSN     = $(shell git describe --always --tags --abbrev=0 | sed 's/^v//')
PROJECT = $(notdir $(PWD))
TARBALL = $(PROJECT)-$(VSN)

DIALYZER = dialyzer
REBAR   := $(shell which rebar3 2>/dev/null)
REBAR   := $(if $(REBAR),$(REBAR),$(shell which rebar 2>/dev/null))

ifeq (,$(REBAR))
$(error rebar and rebar3 not found!)
endif

.PHONY : all clean test docs doc clean-docs dialyzer help

all: ## Compile the project (default target)
	@$(REBAR) compile

clean: ## Remove build artifacts
	@$(REBAR) $@
	@rm -rf ebin erl_crash.dump _build

path: ## Print the rebar3 code path
	@echo $(shell $(REBAR) $@)

doc docs: ## Generate documentation with ex_doc
	mkdir -p doc
	$(REBAR) ex_doc

test: ## Run the EUnit test suite
	@$(REBAR) eunit --verbose

info: ## Show build info for the C++ port (c_src)
	@$(MAKE) -C c_src $@

test-debug: ## Run EUnit tests with OPTIMIZE=0
	@OPTIMIZE=0 $(REBAR) eunit

publish: docs clean ## Publish the package to hex.pm
	$(REBAR) hex publish$(if $(replace), --replace)

deprecate: ## Deprecate a hex release: make deprecate vsn=X.Y.Z
	@if [ -z $(vsn) ]; then \
    echo "Usage: $(MAKE) $@ vsn=X.Y.Z      - Deprecate version X.Y.Z"; \
    exit 1; \
  fi
	$(REBAR) hex retire erlexec $(vsn) deprecated --message Deprecated

tar: ## Create a source tarball
	@rm -f $(TARBALL).tgz; \
	cd ..; \
    tar zcf $(TARBALL).tgz --exclude="core*" --exclude="erl_crash.dump" \
		--exclude="*.tgz" --exclude="*.swp" --exclude="c_src" \
		--exclude="Makefile" --exclude="rebar.*" --exclude="*.mk" \
		--exclude="*.o" --exclude="_build" --exclude=".git*" $(PROJECT) && \
		mv $(TARBALL).tgz $(PROJECT)/ && echo "Created $(TARBALL).tgz"

dialyzer: build.plt ## Run dialyzer on ebin
	$(DIALYZER) -nn --plt $< ebin

# Deletes the GitHub release for vsn, its tag on GitHub (--cleanup-tag), and
# the local git tag. hex.pm is not touched. The version must be given
# explicitly, so the current release is not removed by accident, and the
# user must type the version to confirm. The GitHub repository is GH_REPO
# (default saleyn/erlexec); override with GH_REPO=owner/name.
GH_REPO ?= saleyn/erlexec

delete-release: ## Delete GitHub release and tag: make delete-release vsn=X.Y.Z
	@if [ -z "$(vsn)" ]; then \
	  echo "Usage: $(MAKE) $@ vsn=X.Y.Z      - Delete the GitHub release and tag X.Y.Z"; \
	  exit 1; \
	fi
	@if ! echo "$(vsn)" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$$'; then \
	  echo "vsn must look like X.Y.Z, got '$(vsn)'"; exit 1; \
	fi
	@echo "This deletes the GitHub release, its tag '$(vsn)' on GitHub, and the local tag."
	@printf "Type '$(vsn)' to confirm: "; read ans; \
	if [ "$$ans" != "$(vsn)" ]; then echo "Aborted."; exit 1; fi
	@gh release delete "$(vsn)" -R "$(GH_REPO)" --yes --cleanup-tag
	@git tag -d "$(vsn)" >/dev/null 2>&1 \
	  && echo "Deleted local tag '$(vsn)'." \
	  || echo "No local tag '$(vsn)'."

build.plt:
	$(DIALYZER) -q --build_plt --apps erts kernel stdlib --output_plt $@

help: ## Show this list of targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z_. -]+:.*## / {printf "  %-14s %s\n", $$1, $$2}' $(MAKEFILE_LIST)
