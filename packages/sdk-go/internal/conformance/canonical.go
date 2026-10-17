// Copied from the product contract runtime by tools/generate.py; DO NOT EDIT here.
// Package conformance supplies an independent strict JSON/JCS oracle.
// It has no credentials, policy evaluator or dispatch authority.
package conformance

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const MaxBytes = 1048576

var kinds = map[string]bool{"action-intent": true, "delegation-grant": true, "policy-bundle": true, "policy-activation": true, "policy-decision": true, "approval-record": true, "execution-authorization": true, "execution-admission": true, "evidence-record": true, "execution-receipt": true, "log-checkpoint": true}

func invalid(code string) error { return errors.New(code) }

type parser struct {
	raw         []byte
	pos, values int
}

func (p *parser) space() {
	for p.pos < len(p.raw) && bytes.ContainsRune([]byte(" \r\n\t"), rune(p.raw[p.pos])) {
		p.pos++
	}
}
func (p *parser) take(c byte) error {
	p.space()
	if p.pos >= len(p.raw) || p.raw[p.pos] != c {
		return invalid("Json")
	}
	p.pos++
	return nil
}
func (p *parser) str() (string, error) {
	start := p.pos
	p.pos++
	for p.pos < len(p.raw) {
		c := p.raw[p.pos]
		p.pos++
		if c == '\\' {
			if p.pos >= len(p.raw) {
				return "", invalid("Json")
			}
			escape := p.raw[p.pos]
			p.pos++
			if escape == 'u' {
				if p.pos+4 > len(p.raw) {
					return "", invalid("Json")
				}
				n, e := strconv.ParseUint(string(p.raw[p.pos:p.pos+4]), 16, 16)
				if e != nil {
					return "", invalid("Json")
				}
				p.pos += 4
				if n >= 0xd800 && n <= 0xdbff {
					if p.pos+6 > len(p.raw) || string(p.raw[p.pos:p.pos+2]) != "\\u" {
						return "", invalid("Json")
					}
					m, e := strconv.ParseUint(string(p.raw[p.pos+2:p.pos+6]), 16, 16)
					if e != nil || m < 0xdc00 || m > 0xdfff {
						return "", invalid("Json")
					}
					p.pos += 6
				} else if n >= 0xdc00 && n <= 0xdfff {
					return "", invalid("Json")
				}
			}
		} else if c == '"' {
			var s string
			if json.Unmarshal(p.raw[start:p.pos], &s) != nil {
				return "", invalid("Json")
			}
			if len(s) > 65536 {
				return "", invalid("Limit")
			}
			return s, nil
		}
	}
	return "", invalid("Json")
}
func (p *parser) value(depth int) (any, error) {
	p.space()
	p.values++
	if p.values > 16384 {
		return nil, invalid("Limit")
	}
	if p.pos >= len(p.raw) {
		return nil, invalid("Json")
	}
	c := p.raw[p.pos]
	if c == '"' {
		return p.str()
	}
	if c == '{' || c == '[' {
		if depth >= 32 {
			return nil, invalid("Limit")
		}
		p.pos++
		p.space()
		close := byte(']')
		if c == '{' {
			close = '}'
		}
		object := map[string]any{}
		array := []any{}
		if p.pos < len(p.raw) && p.raw[p.pos] == close {
			p.pos++
			if c == '{' {
				return object, nil
			}
			return array, nil
		}
		for {
			p.space()
			if c == '{' {
				if p.pos >= len(p.raw) || p.raw[p.pos] != '"' {
					return nil, invalid("Json")
				}
				key, e := p.str()
				if e != nil {
					return nil, e
				}
				if _, ok := object[key]; ok {
					return nil, invalid("DuplicateKey")
				}
				if len(object) >= 256 {
					return nil, invalid("Limit")
				}
				if e = p.take(':'); e != nil {
					return nil, e
				}
				v, e := p.value(depth + 1)
				if e != nil {
					return nil, e
				}
				object[key] = v
			} else {
				if len(array) >= 1024 {
					return nil, invalid("Limit")
				}
				v, e := p.value(depth + 1)
				if e != nil {
					return nil, e
				}
				array = append(array, v)
			}
			p.space()
			if p.pos < len(p.raw) && p.raw[p.pos] == close {
				p.pos++
				break
			}
			if e := p.take(','); e != nil {
				return nil, e
			}
		}
		if c == '{' {
			return object, nil
		}
		return array, nil
	}
	start := p.pos
	for p.pos < len(p.raw) && !bytes.ContainsRune([]byte(" \r\n\t,]}"), rune(p.raw[p.pos])) {
		p.pos++
	}
	raw := p.raw[start:p.pos]
	if !json.Valid(raw) {
		return nil, invalid("Json")
	}
	switch string(raw) {
	case "null":
		return nil, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	n, e := strconv.ParseFloat(string(raw), 64)
	if e != nil || math.IsInf(n, 0) || math.IsNaN(n) || (math.Trunc(n) == n && math.Abs(n) > 9007199254740991) {
		return nil, invalid("Number")
	}
	return n, nil
}
func Parse(raw []byte) (any, error) {
	if len(raw) > MaxBytes {
		return nil, invalid("Limit")
	}
	if !utf8.Valid(raw) {
		return nil, invalid("Json")
	}
	p := parser{raw: raw}
	v, e := p.value(0)
	if e != nil {
		return nil, e
	}
	p.space()
	if p.pos != len(raw) {
		return nil, invalid("Json")
	}
	return v, nil
}
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString("\\\"")
		case '\\':
			b.WriteString("\\\\")
		case '\b':
			b.WriteString("\\b")
		case '\t':
			b.WriteString("\\t")
		case '\n':
			b.WriteString("\\n")
		case '\f':
			b.WriteString("\\f")
		case '\r':
			b.WriteString("\\r")
		default:
			if r < 32 {
				fmt.Fprintf(&b, "\\u%04x", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
func render(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		if x {
			return "true"
		}
		return "false"
	case string:
		return quote(x)
	case float64:
		if x == 0 {
			return "0"
		}
		style := byte('f')
		if math.Abs(x) < 1e-6 || math.Abs(x) >= 1e21 {
			style = 'e'
		}
		s := strconv.FormatFloat(x, style, -1, 64)
		if style == 'e' {
			parts := strings.Split(s, "e")
			exp, _ := strconv.Atoi(parts[1])
			return parts[0] + fmt.Sprintf("e%+d", exp)
		}
		return s
	case []any:
		items := make([]string, len(x))
		for i, item := range x {
			items[i] = render(item)
		}
		return "[" + strings.Join(items, ",") + "]"
	case map[string]any:
		keys := make([]string, 0, len(x))
		for key := range x {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := utf16.Encode([]rune(keys[i])), utf16.Encode([]rune(keys[j]))
			for k := 0; k < len(a) && k < len(b); k++ {
				if a[k] != b[k] {
					return a[k] < b[k]
				}
			}
			return len(a) < len(b)
		})
		items := make([]string, len(keys))
		for i, key := range keys {
			items[i] = quote(key) + ":" + render(x[key])
		}
		return "{" + strings.Join(items, ",") + "}"
	default:
		panic("internal representation")
	}
}
func Canonicalize(raw []byte) ([]byte, error) {
	v, e := Parse(raw)
	if e != nil {
		return nil, e
	}
	result := []byte(render(v))
	if len(result) > MaxBytes {
		return nil, invalid("Limit")
	}
	return result, nil
}
func ObjectDigest(kind string, raw []byte) (string, error) {
	if !kinds[kind] && kind != "delegation-root-authority" && kind != "delegation-agent-ceiling" && kind != "delegation-state" {
		return "", invalid("Domain")
	}
	c, e := Canonicalize(raw)
	if e != nil {
		return "", e
	}
	m := append([]byte("veraxiv:"+kind+":v1\x00"), c...)
	return fmt.Sprintf("sha256:%x", sha256.Sum256(m)), nil
}
