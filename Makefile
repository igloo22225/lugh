.PHONY: build hardware

# macOS builds get the hardened runtime to protect the agent's memory.
SIGN = if [ "$$(go env GOOS)" = darwin ]; then codesign --force --sign - --options runtime yubikey-agent; fi

build:
	go build .
	@$(SIGN)

hardware:
	go build -modfile=hardware.mod -tags=pivpqc .
	@$(SIGN)
