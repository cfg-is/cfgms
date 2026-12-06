// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"errors"
	"reflect"
)

// maxScrubDepth caps how deep a run-variable value is walked. A value nested deeper (or a
// cycle) is dropped from the read copy and replaced by scrubDepthMarker.
const maxScrubDepth = 32

const scrubDepthMarker = "[omitted: nested too deeply]"

// scrubVariableValue returns v with every error it holds, at any depth, scrubbed: no
// stack frames and no variable snapshots. Run variables are served by execution reads, and
// child runs, fan-outs and error workflows keep errors and step results in them. It builds
// new containers (it never writes into v) and leaves every other value untouched and of
// the same type. A plain error is kept as is; an error that wraps a WorkflowError becomes
// the scrubbed WorkflowError.
func scrubVariableValue(v interface{}) interface{} { return deepScrub(v, 0) }

// scrubVariables returns a copy of vars with every value scrubbed.
func scrubVariables(vars map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(vars))
	for k, v := range vars {
		out[k] = deepScrub(v, 1)
	}
	return out
}

func deepScrub(v interface{}, depth int) interface{} {
	if depth > maxScrubDepth {
		return scrubDepthMarker
	}
	if out, ok := scrubKnown(v, depth); ok {
		return out
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Slice:
		return scrubSlice(rv, depth)
	case reflect.Map:
		return scrubMap(rv, depth)
	}
	return v
}

// scrubKnown handles the engine's own types and errors.
func scrubKnown(v interface{}, depth int) (interface{}, bool) {
	switch t := v.(type) {
	case *WorkflowError:
		return scrubErrorDetails(t), true
	case WorkflowError:
		c := scrubErrorDetails(&t)
		return *c, true
	case StepResult:
		return scrubStepResultDeep(t, depth), true
	case *StepResult:
		if t == nil {
			return t, true
		}
		c := scrubStepResultDeep(*t, depth)
		return &c, true
	case ExecutionStep:
		t.Variables = nil
		return t, true
	case *ExecutionStep:
		if t == nil {
			return t, true
		}
		c := *t
		c.Variables = nil
		return &c, true
	case error:
		return scrubWrappedError(t), true
	}
	return nil, false
}

// scrubWrappedError replaces an error that wraps a WorkflowError with the scrubbed
// WorkflowError, and keeps any other error. A nil pointer held in the error interface is
// kept without being unwrapped: its Unwrap method may dereference the receiver.
func scrubWrappedError(err error) error {
	if rv := reflect.ValueOf(err); rv.Kind() == reflect.Pointer && rv.IsNil() {
		return err
	}
	var we *WorkflowError
	if errors.As(err, &we) && we != nil {
		return scrubErrorDetails(we)
	}
	return err
}

func scrubStepResultDeep(r StepResult, depth int) StepResult {
	r = scrubStepResult(r)
	if r.Output != nil {
		out := make(map[string]interface{}, len(r.Output))
		for k, v := range r.Output {
			out[k] = deepScrub(v, depth+1)
		}
		r.Output = out
	}
	return r
}

// holdsScrubbable reports whether elements of type t can contain an error or step result.
func holdsScrubbable(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Interface, reflect.Pointer, reflect.Struct, reflect.Map, reflect.Slice, reflect.Array:
		return true
	}
	return false
}

func scrubSlice(rv reflect.Value, depth int) interface{} {
	if rv.IsNil() || !holdsScrubbable(rv.Type().Elem()) {
		return rv.Interface()
	}
	out := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
	for i := 0; i < rv.Len(); i++ {
		setScrubbed(out.Index(i), rv.Index(i), depth+1)
	}
	return out.Interface()
}

func scrubMap(rv reflect.Value, depth int) interface{} {
	if rv.IsNil() || !holdsScrubbable(rv.Type().Elem()) {
		return rv.Interface()
	}
	out := reflect.MakeMapWithSize(rv.Type(), rv.Len())
	iter := rv.MapRange()
	for iter.Next() {
		elem := reflect.New(rv.Type().Elem()).Elem()
		setScrubbed(elem, iter.Value(), depth+1)
		out.SetMapIndex(iter.Key(), elem)
	}
	return out.Interface()
}

// setScrubbed stores the scrubbed form of src in dst. A scrubbed value of a type dst
// cannot hold (the depth marker in a typed container, or the scrubbed WorkflowError in a
// container of another error type) becomes the zero value, never the original.
func setScrubbed(dst, src reflect.Value, depth int) {
	if !src.CanInterface() {
		dst.Set(src)
		return
	}
	scrubbed := deepScrub(src.Interface(), depth)
	sv := reflect.ValueOf(scrubbed)
	switch {
	case !sv.IsValid():
		dst.Set(reflect.Zero(dst.Type()))
	case sv.Type().AssignableTo(dst.Type()):
		dst.Set(sv)
	default:
		dst.Set(reflect.Zero(dst.Type()))
	}
}
