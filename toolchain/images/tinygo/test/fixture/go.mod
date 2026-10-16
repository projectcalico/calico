module fixture

go 1.27.4

// go-re2 stops at v1.7.0, the version gateway/coraza-wasm links. It is the
// last release with the prebuilt wasm static archives (internal/wasm/*.a)
// that a TinyGo build links. From v1.8.0 the module ships only libcre2.wasm
// for the wazero runtime, which cannot run inside a wasm plugin, so a TinyGo
// build has no RE2 to link. Do not bump past v1.7.0.
require (
	github.com/wasilibs/go-libinjection v0.5.0
	github.com/wasilibs/go-re2 v1.7.0
)

require (
	github.com/corazawaf/libinjection-go v0.3.7 // indirect
	github.com/magefile/mage v1.17.2 // indirect
	github.com/tetratelabs/wazero v1.12.0 // indirect
	github.com/wasilibs/wazero-helpers v0.0.0-20240620070341-3dff1577cd52 // indirect
	golang.org/x/sys v0.50.0 // indirect
)
