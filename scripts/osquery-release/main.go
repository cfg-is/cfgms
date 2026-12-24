// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Command osquery-release prepares the files that the osquery module carries
// for its pinned osquery release (pinnedVersion in
// features/modules/extended/osquery/module.go).
//
// The table schema comes from the source archive of the release:
//
//	https://github.com/osquery/osquery/archive/refs/tags/5.24.1.tar.gz
//
// Unpack it into an empty directory. It is untrusted data: this tool only reads
// the .table files, it never runs anything from the archive.
//
// A new osquery release needs two steps:
//
//  1. Run "schema" on the specs directory of the new source archive and write
//     schema_<version>.json next to the module. Without that file the module
//     refuses every query.
//  2. Review every new or changed table by hand in tables.go. The tests of the
//     module fail until each table and each steering column has an entry.
//
// Usage:
//
//	osquery-release schema --specs <dir> --out <file>
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

// commands maps a subcommand to its function.
var commands = map[string]func(args []string, stdout io.Writer) error{
	"schema": runSchema,
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "osquery-release:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("missing subcommand, use one of: " + commandNames())
	}
	command, ok := commands[args[0]]
	if !ok {
		return fmt.Errorf("unknown subcommand %q, use one of: %s", args[0], commandNames())
	}
	return command(args[1:], stdout)
}

func commandNames() string {
	names := make([]string, 0, len(commands))
	for name := range commands {
		names = append(names, name)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}
