// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logredact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

// maxDepth bounds nesting; what lies deeper is removed.
const maxDepth = 8

// Fields returns a copy of fields without secrets: the value of a sensitive key
// (the rules of pkg/audit), and that of "value" next to a "name" or "key" field
// with a sensitive name, is removed whole; every other passes String.
func (r *Redactor) Fields(fields map[string]string) map[string]string {
	if fields == nil {
		return nil
	}
	out := make(map[string]string, len(fields))
	named := namesSecret(fields)
	for key, value := range fields {
		if sensitiveKey(key) || named && isValueKey(key) {
			value = Placeholder
		} else {
			value = r.String(value)
		}
		out[r.String(key)] = value
	}
	return out
}

// Any flattens a logger's fields into redacted strings. An error or Stringer
// becomes its text, a nested map becomes "key.child" fields, and a list or
// struct becomes JSON.
func (r *Redactor) Any(fields map[string]interface{}) map[string]string {
	if fields == nil {
		return nil
	}
	out := make(map[string]string, len(fields))
	named := namesSecret(fields)
	for key, value := range fields {
		r.flatten(out, key, value, 0, named && isValueKey(key))
	}
	return out
}

func (r *Redactor) flatten(out map[string]string, key string, value any, depth int, secret bool) {
	name := r.String(key)
	if secret || sensitiveKey(key) || depth > maxDepth {
		out[name] = Placeholder
		return
	}
	switch v := plain(value).(type) {
	case string:
		out[name] = r.String(v)
	case map[string]any:
		if len(v) == 0 {
			out[name] = "{}"
		}
		named := namesSecret(v)
		for child, inner := range v {
			r.flatten(out, key+"."+child, inner, depth+1, named && isValueKey(child))
		}
	default:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(r.tree(v, depth)); err != nil {
			out[name] = Placeholder
			return
		}
		out[name] = strings.TrimSuffix(buf.String(), "\n")
	}
}

// tree redacts a value inside a list.
func (r *Redactor) tree(value any, depth int) any {
	if depth > maxDepth {
		return Placeholder
	}
	switch v := plain(value).(type) {
	case string:
		return r.String(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		named := namesSecret(v)
		for key, inner := range v {
			if sensitiveKey(key) || named && isValueKey(key) {
				out[r.String(key)] = Placeholder
			} else {
				out[r.String(key)] = r.tree(inner, depth+1)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, inner := range v {
			out[i] = r.tree(inner, depth+1)
		}
		return out
	default:
		return Placeholder
	}
}

// plain turns value into a string, a map[string]any or a []any, one level deep.
func plain(value any) (result any) {
	switch v := value.(type) {
	case nil:
		return "<nil>"
	case string:
		return v
	case []byte:
		return string(v)
	case map[string]any:
		return v
	case []any:
		return v
	case error, fmt.Stringer:
		// fmt recovers from a panicking or nil receiver.
		return fmt.Sprintf("%v", v)
	}
	unprintable := fmt.Sprintf("[unprintable %T]", value)
	defer func() {
		if recover() != nil {
			result = unprintable
		}
	}()
	if converted, ok := plainReflected(reflect.ValueOf(value)); ok {
		return converted
	}
	return plainJSON(value, unprintable)
}

// plainReflected handles the kinds that need no JSON form.
func plainReflected(rv reflect.Value) (any, bool) {
	switch {
	case rv.Kind() >= reflect.Bool && rv.Kind() <= reflect.Complex128:
		return fmt.Sprint(rv.Interface()), true
	case rv.Kind() == reflect.String:
		return rv.String(), true
	case rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array:
		out := make([]any, rv.Len())
		for i := range out {
			out[i] = rv.Index(i).Interface()
		}
		return out, true
	case rv.Kind() == reflect.Map:
		out := make(map[string]any, rv.Len())
		for it := rv.MapRange(); it.Next(); {
			out[fmt.Sprint(it.Key().Interface())] = it.Value().Interface()
		}
		return out, true
	}
	return nil, false
}

// plainJSON takes a struct or pointer through its JSON form, so that field
// names meet the key rules.
func plainJSON(value any, unprintable string) any {
	data, err := json.Marshal(value)
	if err != nil {
		return unprintable
	}
	var decoded any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err != nil {
		return unprintable
	}
	if n, ok := decoded.(json.Number); ok {
		return n.String()
	}
	return plain(decoded)
}
