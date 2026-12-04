.PHONY: build hardware
build:
	go run ./contrib/piv-object-overlay build .

hardware:
	go run ./contrib/piv-object-overlay -hardware build .
