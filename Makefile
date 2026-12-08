# Version comes from git tags: tag vX.Y.Z builds X.Y.Z. Commits after a tag
# build e.g. 0.1.0-3-gabc1234, and uncommitted changes add -dirty. Override
# with `make VERSION=...`.
VERSION ?= $(shell git describe --tags --match 'v[0-9]*' --dirty 2>/dev/null | sed 's/^v//' || true)
ifeq ($(strip $(VERSION)),)
VERSION := 0.0.0-dev
endif
ARCHES  ?= amd64 arm64
LDFLAGS := -s -w -X main.version=$(VERSION)
GOFLAGS := -trimpath

.PHONY: all build package test vet icons clean version

all: test build

version:
	@echo $(VERSION)

build: $(foreach a,$(ARCHES),dist/notifyhub-$(VERSION)-linux-$(a))

dist/notifyhub-$(VERSION)-linux-%: $(shell find cmd internal web -type f) go.mod go.sum
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=$* go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $@ ./cmd/notifyhub

# Release tarballs, one per architecture, each unpacking to
# notifyhub-<version>-linux-<arch>/ with the binary, installer and deploy files.
# Portable tar flags only, so it also works with macOS's bsdtar.
PKG_FILES := deploy/install.sh deploy/purge.sh deploy/nginx-notifyhub.conf deploy/nginx-notifyhub-cloudflare.conf deploy/apache-notifyhub-cloudflare.conf \
             deploy/cloudflare-sync.sh deploy/cloudflare.md deploy/nftables-notifyhub.nft deploy/fail2ban README.md

package: build
	@for a in $(ARCHES); do \
	  n=notifyhub-$(VERSION)-linux-$$a; s=dist/.stage-$$a; \
	  rm -rf $$s; mkdir -p $$s/$$n; \
	  cp -R dist/$$n $(PKG_FILES) $$s/$$n/ && \
	  tar -C $$s -czf dist/$$n.tar.gz $$n && \
	  rm -rf $$s && echo "dist/$$n.tar.gz"; \
	done

test:
	go vet ./...
	go test -race ./...

icons:
	go run ./tools/genicons

clean:
	rm -rf dist
