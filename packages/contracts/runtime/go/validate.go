package conformance

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

var catalog map[string]any

func init() {
	if json.Unmarshal([]byte(catalogJSON), &catalog) != nil {
		panic("invalid compiled catalog")
	}
}
func dict(v any) map[string]any             { m, _ := v.(map[string]any); return m }
func has(m map[string]any, key string) bool { _, ok := m[key]; return ok }
func number(v any) float64                  { n, _ := v.(float64); return n }
func str(v any) string                      { s, _ := v.(string); return s }
func list(v any) []any                      { a, _ := v.([]any); return a }
func stamp(v any) (time.Time, error) {
	s, ok := v.(string)
	if !ok || !regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`).MatchString(s) {
		return time.Time{}, invalid("Schema")
	}
	t, e := time.Parse("2006-01-02T15:04:05.000Z", s)
	if e != nil || t.Format("2006-01-02T15:04:05.000Z") != s {
		return time.Time{}, invalid("Schema")
	}
	return t, nil
}
func validateValue(name string, value any) error {
	s, ok := catalog[name]
	if !ok {
		return invalid("Unsupported")
	}
	if e := check(dict(s), value); e != nil {
		return e
	}
	return semantics(name, value)
}

// Validate consumes raw bytes; ordinary json.Unmarshal is never the trust boundary.
func Validate(name string, raw []byte) (any, error) {
	v, e := Parse(raw)
	if e != nil {
		return nil, e
	}
	if e = validateValue(name, v); e != nil {
		return nil, e
	}
	return v, nil
}
func check(s map[string]any, v any) error {
	supported := "|$schema|$id|title|$ref|type|const|enum|oneOf|allOf|if|then|else|required|properties|additionalProperties|maxProperties|items|minItems|maxItems|uniqueItems|minLength|maxLength|pattern|format|minimum|maximum|"
	for k := range s {
		if !strings.Contains(supported, "|"+k+"|") {
			return invalid("Unsupported")
		}
	}
	fail := func() error { return invalid("Schema") }
	if ref, ok := s["$ref"].(string); ok {
		if !strings.HasPrefix(ref, "veraxiv://schemas/") {
			return invalid("Unsupported")
		}
		parts := strings.Split(strings.TrimPrefix(ref, "veraxiv://schemas/"), "/")
		if len(parts) != 2 {
			return invalid("Unsupported")
		}
		name := parts[0]
		switch parts[1] {
		case "1.0":
		case "1.1":
			name += "-v1-1"
		default:
			return invalid("Unsupported")
		}
		return validateValue(name, v)
	}
	if branches, ok := s["oneOf"].([]any); ok {
		count := 0
		for _, b := range branches {
			if check(dict(b), v) == nil {
				count++
			}
		}
		if count != 1 {
			return fail()
		}
	}
	for _, b := range list(s["allOf"]) {
		if e := check(dict(b), v); e != nil {
			return e
		}
	}
	if condition, ok := s["if"]; ok {
		branch := "else"
		if check(dict(condition), v) == nil {
			branch = "then"
		}
		if e := check(dict(s[branch]), v); e != nil {
			return e
		}
	}
	if has(s, "const") && !reflect.DeepEqual(s["const"], v) {
		return fail()
	}
	if a, ok := s["enum"].([]any); ok {
		match := false
		for _, x := range a {
			if reflect.DeepEqual(x, v) {
				match = true
			}
		}
		if !match {
			return fail()
		}
	}
	if t, ok := s["type"].(string); ok {
		valid := false
		switch t {
		case "object":
			_, valid = v.(map[string]any)
		case "array":
			_, valid = v.([]any)
		case "string":
			_, valid = v.(string)
		case "boolean":
			_, valid = v.(bool)
		case "null":
			valid = v == nil
		case "number", "integer":
			n, ok := v.(float64)
			valid = ok && !math.IsNaN(n) && !math.IsInf(n, 0)
			if t == "integer" {
				valid = valid && math.Trunc(n) == n && math.Abs(n) <= 9007199254740991
			}
		default:
			return invalid("Unsupported")
		}
		if !valid {
			return fail()
		}
	}
	switch x := v.(type) {
	case map[string]any:
		for _, k := range list(s["required"]) {
			if !has(x, str(k)) {
				return fail()
			}
		}
		if has(s, "maxProperties") && float64(len(x)) > number(s["maxProperties"]) {
			return fail()
		}
		props := dict(s["properties"])
		for k, value := range x {
			if p, ok := props[k]; ok {
				if e := check(dict(p), value); e != nil {
					return e
				}
			} else if s["additionalProperties"] == false {
				return fail()
			}
		}
	case []any:
		if has(s, "minItems") && float64(len(x)) < number(s["minItems"]) || has(s, "maxItems") && float64(len(x)) > number(s["maxItems"]) {
			return fail()
		}
		if s["uniqueItems"] == true {
			for i, a := range x {
				for _, b := range x[:i] {
					if reflect.DeepEqual(a, b) {
						return fail()
					}
				}
			}
		}
		if item, ok := s["items"]; ok {
			for _, a := range x {
				if e := check(dict(item), a); e != nil {
					return e
				}
			}
		}
	case string:
		n := float64(utf8.RuneCountInString(x))
		if has(s, "minLength") && n < number(s["minLength"]) || has(s, "maxLength") && n > number(s["maxLength"]) {
			return fail()
		}
		if pattern, ok := s["pattern"].(string); ok {
			r, e := regexp.Compile(pattern)
			if e != nil {
				return invalid("Unsupported")
			}
			if !r.MatchString(x) {
				return fail()
			}
		}
		if format, ok := s["format"].(string); ok {
			if format != "date-time" {
				return invalid("Unsupported")
			}
			if _, e := stamp(x); e != nil {
				return e
			}
		}
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || has(s, "minimum") && x < number(s["minimum"]) || has(s, "maximum") && x > number(s["maximum"]) {
			return fail()
		}
	}
	return nil
}
func semantics(name string, value any) error {
	if m, ok := value.(map[string]any); ok && name == "github-release-normalization-request" {
		native := m["native_request"].(map[string]any)
		tag := native["tag"].(string)
		if native["expected_merge_commit"] == strings.Repeat("0", 40) || native["expected_pr_head_commit"] == strings.Repeat("0", 40) || strings.Contains(tag, "..") || strings.HasSuffix(tag, ".") || strings.HasSuffix(tag, ".lock") || native["artifact_digest"] != m["artifact_refs"].([]any)[0].(map[string]any)["digest"] {
			return invalid("Semantic")
		}
	}
	if m, ok := value.(map[string]any); ok && (name == "action-intent" || name == "action-proposal") && m["action_type"] == "code.release" {
		tag := m["resource"].(map[string]any)["tag"].(string)
		if m["parameters"].(map[string]any)["expected_merge_commit"] == strings.Repeat("0", 40) || m["parameters"].(map[string]any)["expected_pr_head_commit"] == strings.Repeat("0", 40) || strings.Contains(tag, "..") || strings.HasSuffix(tag, ".") || strings.HasSuffix(tag, ".lock") || m["parameters"].(map[string]any)["artifact_digest"] != m["artifact_refs"].([]any)[0].(map[string]any)["digest"] {
			return invalid("Semantic")
		}
	}
	fail := func() error { return invalid("Semantic") }
	if v, ok := value.(map[string]any); ok {
		if e := validatePredicates(name, v); e != nil {
			return e
		}
		for _, p := range timestampOrders {
			if has(v, p[0]) && has(v, p[1]) {
				a, e := stamp(v[p[0]])
				if e != nil {
					return e
				}
				b, e := stamp(v[p[1]])
				if e != nil {
					return e
				}
				if a.After(b) || p[2] == "strict" && a.Equal(b) {
					return fail()
				}
			}
		}
		if v["type"] == "integer_range" && number(v["minimum"]) > number(v["maximum"]) {
			return fail()
		}
		if (name == "action-intent" || name == "action-proposal") && (v["action_type"] == "deploy.promote" || v["action_type"] == "deploy.rollback") {
			p := dict(v["parameters"])
			seen := map[string]bool{}
			total := 0.0
			for _, x := range list(p["traffic"]) {
				t := dict(x)
				r := str(t["revision"])
				if seen[r] {
					return fail()
				}
				seen[r] = true
				total += number(t["percent"])
			}
			if total != 100 || !seen[str(p["revision"])] {
				return fail()
			}
		}
		switch name {
		case "key-history":
			seen := map[string]bool{}
			for _, x := range list(v["keys"]) {
				k := dict(x)
				id := str(k["key_id"])
				a, e := stamp(k["not_before"])
				if e != nil {
					return e
				}
				b, e := stamp(k["not_after"])
				if e != nil {
					return e
				}
				public, e := base64.RawURLEncoding.Strict().DecodeString(str(k["public_key"]))
				if e != nil || seen[id] || !a.Before(b) || base64.RawURLEncoding.EncodeToString(public) != str(k["public_key"]) || k["algorithm"] == "Ed25519" && len(public) != 32 || k["algorithm"] == "P256" && (len(public) != 65 || public[0] != 4) {
					return fail()
				}
				seen[id] = true
			}

		}
		for _, item := range v {
			if e := semantics("", item); e != nil {
				return e
			}
		}
	} else if a, ok := value.([]any); ok {
		refs := map[string]string{}
		for _, item := range a {
			v := dict(item)
			if has(v, "id") && has(v, "digest") {
				id, d := str(v["id"]), str(v["digest"])
				if old, ok := refs[id]; ok && old != d {
					return fail()
				}
				refs[id] = d
			}
			if e := semantics("", item); e != nil {
				return e
			}
		}
	}
	return nil
}
