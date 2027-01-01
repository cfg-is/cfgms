//go:build linux

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// This test reads the source tree, so like the other architecture tests it runs
// on Linux only: the result is the same on every platform.
package client

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Only the re-admission path may replace the trust set without the old
// certificates, so it has one caller and is never wired to a command.
func TestReplaceSigningCertificatesHasOneProductionCaller(t *testing.T) {
	const name = "ReplaceSigningCertificates"
	repo := filepath.Join("..", "..", "..")
	var calls, refs []string
	fset := token.NewFileSet()
	for _, dir := range []string{"cmd", "features", "pkg"} {
		err := filepath.WalkDir(filepath.Join(repo, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "node_modules" || d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(path) // #nosec G304 - repo source file
			if err != nil {
				return err
			}
			if !bytes.Contains(src, []byte(name)) {
				return nil
			}
			file, err := parser.ParseFile(fset, path, src, 0)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(repo, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			// Any selector counts, so a method value handed to a command
			// registration is caught as well as a call.
			ast.Inspect(file, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.SelectorExpr:
					if v.Sel.Name == name {
						refs = append(refs, rel)
					}
				case *ast.CallExpr:
					if sel, ok := v.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == name {
						calls = append(calls, rel)
					}
				}
				return true
			})
			return nil
		})
		require.NoError(t, err)
	}
	want := []string{"cmd/steward/identity_lifecycle.go"}
	assert.True(t, slices.Equal(want, calls), "production callers: %v", calls)
	assert.True(t, slices.Equal(want, refs), "production references: %v", refs)
}
