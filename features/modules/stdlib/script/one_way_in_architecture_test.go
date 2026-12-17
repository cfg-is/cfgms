// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// One way in (Epic #6900): a library script is put on the execution queue only for
// a step of a workflow run. QueueExecution refuses a library script at run time
// (ErrLibraryScriptNeedsStep) unless it is the dispatcher's retry copy of a queued
// step; QueueStepExecution queues one only with the step capability. These tests
// fail when any other non-test code calls the queue entries, mints the step
// capability or starts a script step: a new caller must be classified here.

// oneWayInRepoRoot is the module root relative to this package.
const oneWayInRepoRoot = "../../../.."

// callSitesOf returns, for every non-test Go file under the given roots, the
// enclosing declaration of each call to a function or method named one of names,
// as "<dir relative to base>.<func>" or "<dir>.(*Recv).<method>"; a call outside
// any function is attributed to "<dir>.<package scope>".
func callSitesOf(t *testing.T, base string, roots []string, names ...string) []string {
	t.Helper()
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	found := map[string]bool{}
	for _, top := range roots {
		err := filepath.WalkDir(filepath.Join(base, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, perr := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if perr != nil {
				return perr
			}
			rel, _ := filepath.Rel(base, filepath.Dir(path))
			dir := filepath.ToSlash(rel)
			record := func(n ast.Node, where string) {
				ast.Inspect(n, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					var name string
					switch fn := call.Fun.(type) {
					case *ast.SelectorExpr:
						name = fn.Sel.Name
					case *ast.Ident:
						name = fn.Name
					}
					if want[name] {
						found[dir+"."+where] = true
					}
					return true
				})
			}
			for _, decl := range file.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok {
					record(decl, "<package scope>")
					continue
				}
				record(fd, funcDeclName(fd))
			}
			return nil
		})
		require.NoError(t, err)
	}
	out := make([]string, 0, len(found))
	for f := range found {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// funcDeclName is "Func" or "(*Recv).Method" / "(Recv).Method".
func funcDeclName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	recv := fd.Recv.List[0].Type
	star := ""
	if s, ok := recv.(*ast.StarExpr); ok {
		star, recv = "*", s.X
	}
	if idx, ok := recv.(*ast.IndexExpr); ok {
		recv = idx.X
	}
	ident, _ := recv.(*ast.Ident)
	name := ""
	if ident != nil {
		name = ident.Name
	}
	return "(" + star + name + ")." + fd.Name.Name
}

func productCallSites(t *testing.T, names ...string) []string {
	t.Helper()
	return callSitesOf(t, oneWayInRepoRoot, []string{"cmd", "features", "pkg"}, names...)
}

// A library script is queued with the step capability only by the workflow script
// step: its queued and restricted forms (queueStep) and the run it starts
// (controllerrun.StartScriptStep, which queues each device in queueDevice).
func TestOneWayIn_QueueStepExecutionCallers(t *testing.T) {
	assert.Equal(t, []string{
		"features/controller/run.(*ScriptStep).queueDevice",
		"features/workflow/nodes.(*ScriptNode).queueStep",
	}, productCallSites(t, "QueueStepExecution"))
}

// Only the workflow script step holds the step capability.
func TestOneWayIn_StepCapabilityHolders(t *testing.T) {
	assert.Equal(t, []string{
		"features/workflow/nodes.(*ScriptNode).queueStep",
		"features/workflow/nodes.(*ScriptNode).runStepSpec",
	}, productCallSites(t, "NewStepCapability"))
}

// The run of a library script starts only from the workflow script step.
func TestOneWayIn_StartScriptStepCallers(t *testing.T) {
	assert.Equal(t, []string{
		"features/workflow/nodes.(*ScriptNode).executeRunStep",
	}, productCallSites(t, "StartScriptStep"))
}

// QueueExecution refuses a library script, so its callers queue what is not one,
// allowed by name: an inline command, a steward action, and the dispatcher's retry
// of a queued step (a RetryCopy of the entry the queue holds).
func TestOneWayIn_QueueExecutionCallers(t *testing.T) {
	assert.Equal(t, []string{
		"features/controller/dispatcher.(*Dispatcher).requeueIdempotent", // retry of the same queued step
		"features/controller/run.SynthesizeActionRunForDevices",          // steward action
		"features/controller/run.SynthesizeCommandRunForDevices",         // inline command
	}, productCallSites(t, "QueueExecution"))
	assert.Equal(t, []string{
		"features/controller/dispatcher.(*Dispatcher).requeueIdempotent",
	}, productCallSites(t, "RetryCopy"))
}

// The scan finds a call wherever it sits, so a new path that queues a script is not
// missed: inside a method, a function literal and a package-level initializer.
func TestOneWayIn_ScanFindsEveryCall(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "features", "elsewhere")
	require.NoError(t, os.MkdirAll(dir, 0o750))
	src := `package elsewhere

type h struct{ q interface{ QueueExecution(string, any) error } }

func (x *h) start() { go func() { _ = x.q.QueueExecution("d", nil) }() }

var _ = func() error { return queue.QueueStepExecution(cap, "d", nil) }
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.go"), []byte(src), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a_test.go"), []byte("package elsewhere\n\nfunc f() { StartScriptStep() }\n"), 0o600))

	assert.Equal(t, []string{"features/elsewhere.(*h).start"},
		callSitesOf(t, base, []string{"features"}, "QueueExecution"))
	assert.Equal(t, []string{"features/elsewhere.<package scope>"},
		callSitesOf(t, base, []string{"features"}, "QueueStepExecution"))
	assert.Empty(t, callSitesOf(t, base, []string{"features"}, "StartScriptStep"), "test files are not product code")
}
