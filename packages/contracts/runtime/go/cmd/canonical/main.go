package main

import (
	"fmt"
	"io"
	"os"
	contracts "veraxiv.local/contracts-conformance"
)

func main() {
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, contracts.MaxBytes+1))
	var result []byte
	if e == nil {
		if len(os.Args) > 1 {
			var digest string
			digest, e = contracts.ObjectDigest(os.Args[1], raw)
			result = []byte(digest)
		} else {
			result, e = contracts.Canonicalize(raw)
		}
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, `{"operation":"contracts","code":"Invalid"}`)
		os.Exit(1)
	}
	if _, e = os.Stdout.Write(result); e != nil {
		os.Exit(1)
	}
}
