.PHONY: build hardware

# macOS builds get the hardened runtime to protect the agent's memory.
SIGN = if [ "$$(go env GOOS)" = darwin ]; then codesign --force --sign - --options runtime yubikey-agent; fi

build:
	go run ./contrib/piv-object-overlay build .
	@$(SIGN)

hardware:
	go run ./contrib/piv-object-overlay -hardware build .
	@$(SIGN)
