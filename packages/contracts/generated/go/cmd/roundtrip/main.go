package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	contracts "veraxiv.local/contracts"
	runtime "veraxiv.local/contracts-conformance"
)

func main() {
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, runtime.MaxBytes+1))
	var model any
	if len(os.Args) != 2 {
		e = fmt.Errorf("Argument")
	}
	if e == nil {
		model, e = contracts.Decode(os.Args[1], raw)
	}
	var output []byte
	if e == nil {
		output, e = json.Marshal(model)
	}
	if e == nil {
		output, e = runtime.Canonicalize(output)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, `{"operation":"contracts.roundtrip","code":"Invalid"}`)
		os.Exit(1)
	}
	if _, e = os.Stdout.Write(output); e != nil {
		os.Exit(1)
	}
}
