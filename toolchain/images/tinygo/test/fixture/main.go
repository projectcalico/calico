// Copyright (c) 2026 Tigera, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// fixture checks that the calico/tinygo image still links the prebuilt wasm
// static archives in wasilibs/go-re2 v1.7.0, the last release that ships
// them. gateway/coraza-wasm depends on that link. The archives need musl's
// ctype functions, which the image adds to TinyGo's wasi-libc.
//
// pattern and input come from os.Args so the optimizer cannot fold the calls
// away and leave the archives unlinked.
package main

import (
	"os"

	"github.com/wasilibs/go-libinjection"
	"github.com/wasilibs/go-re2"
)

func main() {
	pattern := `^[a-z]+$`
	input := "hello"
	if len(os.Args) > 1 {
		pattern = os.Args[1]
	}
	if len(os.Args) > 2 {
		input = os.Args[2]
	}

	re := re2.MustCompile(pattern)
	if !re.MatchString(input) {
		println("re2: regex match regression")
		return
	}

	if sqli, _ := libinjection.IsSQLi(input); sqli {
		println("libinjection: unexpected sqli on benign input")
		return
	}

	println("calico/tinygo fixture OK")
}
