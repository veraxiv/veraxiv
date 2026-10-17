// Local raw validation utility. No service or authorization capability.
package main

import (
	"fmt"
	"io"
	"os"
	contracts "veraxiv.local/contracts-conformance"
)

func main() {
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, contracts.MaxBytes+1))
	if len(os.Args) != 2 {
		e = fmt.Errorf("Argument")
	}
	if e == nil {
		_, e = contracts.Validate(os.Args[1], raw)
	}
	var output []byte
	if e == nil {
		output, e = contracts.Canonicalize(raw)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, `{"operation":"contracts.validate","code":"Invalid"}`)
		os.Exit(1)
	}
	if _, e = os.Stdout.Write(output); e != nil {
		os.Exit(1)
	}
}
