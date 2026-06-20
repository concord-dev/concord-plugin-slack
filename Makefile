BIN := bin/concord-plugin-slack
VERSION ?= v0.1.0
INSTALL_DIR := $(HOME)/.concord/plugins/slack/$(VERSION)

.PHONY: build install test clean

build:
	go build -o $(BIN) ./cmd/concord-plugin-slack

test:
	go test ./... -count=1

install: build
	mkdir -p $(INSTALL_DIR)
	cp $(BIN) $(INSTALL_DIR)/concord-plugin-slack

clean:
	rm -rf bin
