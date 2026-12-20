.PHONY: build hardware test test-software test-hardware

# macOS builds get the hardened runtime to protect the agent's memory.
SIGN = if [ "$$(go env GOOS)" = darwin ]; then codesign --force --sign - --options runtime lugh; fi

build:
	go build .
	@$(SIGN)

hardware:
	go build -modfile=hardware.mod -tags=pivpqc .
	@$(SIGN)

test-software:
	go test -race ./...
	go test -tags hardware -c -o /dev/null ./internal/agent

test-hardware:
	go test -modfile=hardware.mod -tags=pivpqc -race ./...
	go test -modfile=hardware.mod -tags='pivpqc hardware' -c -o /dev/null ./internal/agent

test: test-software test-hardware
