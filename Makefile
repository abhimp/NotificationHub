VERSION ?= $(shell cat VERSION)
ARCHES  ?= amd64 arm64
LDFLAGS := -s -w -X main.version=$(VERSION)
GOFLAGS := -trimpath

.PHONY: all build package test vet icons clean

all: test build

build: $(foreach a,$(ARCHES),dist/notifyhub-$(VERSION)-linux-$(a))

dist/notifyhub-$(VERSION)-linux-%: $(shell find cmd internal web -type f) go.mod go.sum VERSION
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=$* go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $@ ./cmd/notifyhub

# Release tarballs: binary + installer + nginx example, one per architecture.
package: build
	@for a in $(ARCHES); do \
	  d=dist/notifyhub-$(VERSION)-linux-$$a.pkg; rm -rf $$d; mkdir -p $$d; \
	  cp -r dist/notifyhub-$(VERSION)-linux-$$a deploy/install.sh deploy/nginx-notifyhub.conf deploy/nginx-notifyhub-cloudflare.conf deploy/cloudflare-sync.sh deploy/cloudflare.md deploy/nftables-notifyhub.nft deploy/fail2ban README.md $$d/; \
	  tar -C dist -czf dist/notifyhub-$(VERSION)-linux-$$a.tar.gz --transform "s,^notifyhub-$(VERSION)-linux-$$a.pkg,notifyhub-$(VERSION)," notifyhub-$(VERSION)-linux-$$a.pkg; \
	  rm -rf $$d; echo "dist/notifyhub-$(VERSION)-linux-$$a.tar.gz"; \
	done

test:
	go vet ./...
	go test -race ./...

icons:
	go run ./tools/genicons

clean:
	rm -rf dist
