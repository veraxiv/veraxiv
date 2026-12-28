// Independent standard-library fixture oracle, never execution authority.
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	contracts "veraxiv.local/contracts-conformance"
)

func run() error {
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, contracts.MaxBytes+1))
	if e != nil {
		return e
	}
	v, e := contracts.Parse(raw)
	if e != nil {
		return e
	}
	data, e := json.Marshal(v)
	if e != nil {
		return e
	}
	var request struct {
		Kind      string `json:"kind"`
		PublicKey string `json:"public_key"`
		Envelope  struct {
			Payload   json.RawMessage `json:"payload"`
			Signature string          `json:"signature"`
		} `json:"envelope"`
	}
	if e = json.Unmarshal(data, &request); e != nil {
		return e
	}
	if _, e = contracts.Validate(request.Kind, request.Envelope.Payload); e != nil {
		return e
	}
	payload, e := contracts.Canonicalize(request.Envelope.Payload)
	if e != nil {
		return e
	}
	message := append([]byte("veraxiv:"+request.Kind+":v1\x00"), payload...)
	public, e := base64.RawURLEncoding.Strict().DecodeString(request.PublicKey)
	if e != nil {
		return e
	}
	sig, e := base64.RawURLEncoding.Strict().DecodeString(request.Envelope.Signature)
	if e != nil || len(sig) != 64 {
		return fmt.Errorf("Encoding")
	}
	var metadata struct {
		Algorithm string `json:"algorithm"`
	}
	if e = json.Unmarshal(payload, &metadata); e != nil {
		return e
	}
	valid := false
	switch metadata.Algorithm {
	case "Ed25519":
		if len(public) != 32 {
			return fmt.Errorf("Key")
		}
		valid = ed25519.Verify(public, message, sig)
	case "P256":
		x, y := elliptic.Unmarshal(elliptic.P256(), public)
		if x == nil {
			return fmt.Errorf("Key")
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		half := new(big.Int).Rsh(new(big.Int).Set(elliptic.P256().Params().N), 1)
		if s.Cmp(half) > 0 {
			return fmt.Errorf("Signature")
		}
		digest := sha256.Sum256(message)
		valid = ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest[:], r, s)
	default:
		return fmt.Errorf("Algorithm")
	}
	if !valid {
		return fmt.Errorf("Signature")
	}
	return nil
}
func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, `{"operation":"fixture.oracle","code":"Invalid"}`)
		os.Exit(1)
	}
}
