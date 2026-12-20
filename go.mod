module github.com/igloo22225/lugh

go 1.27.5

require (
	filippo.io/age v1.3.2
	github.com/go-piv/piv-go/v2 v2.5.0
	github.com/godbus/dbus/v5 v5.1.0
	github.com/igloo22225/yubikey-piv-tests v0.0.0-20261220072131-4f5af340fe9f
	github.com/twpayne/go-pinentry-minimal v0.0.0-20220113210447-2a5dc4396c2a
	golang.org/x/crypto v0.59.0
	golang.org/x/sys v0.50.0
	golang.org/x/term v0.48.0
	gopkg.in/yaml.v3 v3.0.1
)

require filippo.io/hpke v0.4.0 // indirect

// Software build (v2cert).
replace github.com/go-piv/piv-go/v2 => github.com/igloo22225/piv-go/v2 v2.0.0-20261220034821-9da395a6024d
