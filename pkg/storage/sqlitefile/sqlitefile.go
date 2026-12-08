// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package sqlitefile holds what the controller-side SQLite open sites share: the
// owner-only file mode (Prepare) for every site and, for the sites that call
// Open, a lock wait on every pooled connection and a single-connection pin for an
// in-memory target. It is stateless and is not a storage provider.
package sqlitefile

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

// lockWaitPragma matches the busy_timeout the SQLite provider's main pool uses
// on the same database file.
const lockWaitPragma = "_pragma=busy_timeout(15000)"

// Open opens dsnOrPath with the "sqlite" driver and returns a pinged pool.
// The database file is pre-created owner-only (see Prepare). The DSN carries a
// 15000 ms busy_timeout, so every pooled connection waits up to that long for a
// write lock instead of failing with SQLITE_BUSY; a PRAGMA run through the pool
// would reach one connection only. An in-memory target (empty name, ":memory:",
// or mode=memory) is pinned to one connection (see pinToOneConnection); for an
// empty or ":memory:" name the caller's query is dropped. A failure to open the
// first connection is returned here, not on first use.
func Open(dsnOrPath string) (*sql.DB, error) {
	dsn, inMemory := lockWaitDSN(dsnOrPath)
	db, err := PrepareAndOpen(dsn)
	if err != nil {
		return nil, err
	}
	if inMemory {
		pinToOneConnection(db)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// PrepareAndOpen runs Prepare on dsnOrPath and opens the same name with the
// "sqlite" driver, adding nothing to it: for an open site that sets its own
// pragmas and pool. The pool is not pinged.
func PrepareAndOpen(dsnOrPath string) (*sql.DB, error) {
	if err := Prepare(dsnOrPath); err != nil {
		return nil, err
	}
	return sql.Open("sqlite", dsnOrPath)
}

// lockWaitDSN returns dsnOrPath carrying lockWaitPragma, and whether it names
// an in-memory database. A bare path stays bare and is opened as written; a
// "file:" prefix would make SQLite decode %XX and cut the name at "#".
func lockWaitDSN(dsnOrPath string) (dsn string, inMemory bool) {
	// A name fileName refuses is not in memory: Prepare returns the same error.
	if name, err := fileName(dsnOrPath); err == nil && (name == "" || name == ":memory:") {
		return "file::memory:?" + lockWaitPragma, true
	}
	sep := "?"
	if strings.Contains(dsnOrPath, "?") {
		sep = "&"
	}
	return dsnOrPath + sep + lockWaitPragma, strings.Contains(dsnOrPath, "mode=memory")
}

// pinToOneConnection pins db, a pool on an in-memory database, to a single,
// never-expiring connection. SQLite gives every connection to an in-memory DSN
// its own private database and frees it when that connection closes, so a
// default pool reads an empty database from each further connection it opens.
// With one connection the database lives for the pool's entire lifetime.
//
// A pinned pool has no second connection to hand out: code that holds open rows
// and runs another statement on the same pool waits on itself forever. Close
// the rows first.
//
// These are the same four calls as pinToOneConnection in
// pkg/storage/providers/sqlite/plugin.go. This package cannot import the
// provider: the provider imports this package, and features/controller may not
// import a provider.
func pinToOneConnection(db *sql.DB) {
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
}

// errAuthority is returned for a "file:" authority that SQLite refuses.
// errNUL is returned for a "file:" name that decodes to a NUL byte: SQLite
// silently ends the name there, so the open is refused instead.
var (
	errAuthority = errors.New("sqlitefile: a file: URI authority other than localhost is not supported")
	errNUL       = errors.New("sqlitefile: a file: URI name that decodes to a NUL byte is not supported")
)

// fileName returns the name of the file SQLite opens for dsnOrPath.
//
// modernc.org/sqlite hands a DSN that starts with "file:" to sqlite3_open_v2
// whole, with SQLITE_OPEN_URI, so SQLite reads it as a URI filename
// (https://www.sqlite.org/uri.html) and fileName reads it the same way: after
// "file://" an empty or "localhost" authority is dropped and any other one is
// an error; the name ends at the first "?" or "#"; then each "%" followed by two
// hex digits is decoded, and a decoded NUL byte is an error. Any other DSN is
// cut at the first "?" (the driver strips that query) and taken as written.
func fileName(dsnOrPath string) (string, error) {
	rest, isURI := strings.CutPrefix(dsnOrPath, "file:")
	if !isURI {
		name, _, _ := strings.Cut(dsnOrPath, "?")
		return name, nil
	}
	if afterSlashes, ok := strings.CutPrefix(rest, "//"); ok {
		authority := afterSlashes
		if i := strings.IndexByte(afterSlashes, '/'); i >= 0 {
			authority = afterSlashes[:i]
		}
		if authority != "" && authority != "localhost" {
			return "", errAuthority
		}
		rest = afterSlashes[len(authority):]
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	return unescapeURIName(rest)
}

// unescapeURIName decodes each "%" followed by two hex digits (either case) in
// name to that byte, as SQLite does. A "%" without two hex digits stays as
// written; net/url would reject it, so it cannot be used here.
func unescapeURIName(name string) (string, error) {
	if !strings.Contains(name, "%") {
		return name, nil
	}
	var b strings.Builder
	b.Grow(len(name))
	for i := 0; i < len(name); i++ {
		if name[i] == '%' && i+2 < len(name) {
			if v, err := hex.DecodeString(name[i+1 : i+3]); err == nil {
				if v[0] == 0 {
					return "", errNUL
				}
				b.WriteByte(v[0])
				i += 2
				continue
			}
		}
		b.WriteByte(name[i])
	}
	return b.String(), nil
}

// Prepare pre-creates the database file owner-only (0600) so that SQLite, which
// gives the -wal and -shm side files the main file's mode, never creates any of
// them world-readable. The file is the one SQLite opens for dsnOrPath (see
// fileName): a "file:" DSN is resolved as a URI filename, so a %XX escape, a "#"
// or a "//localhost" authority names the same file for both. A "file:" DSN with
// an authority SQLite refuses, or a name that decodes to a NUL byte, is an error
// and no file is created. An existing file is left untouched. In-memory and empty targets are
// ignored. Call it immediately before sql.Open("sqlite", ...) with the same DSN.
// Unix mode bits only; Windows ACLs are not handled here.
func Prepare(dsnOrPath string) error {
	if strings.Contains(dsnOrPath, "mode=memory") {
		return nil
	}
	path, err := fileName(dsnOrPath)
	if err != nil {
		return err
	}
	if path == "" || path == ":memory:" {
		return nil
	}
	path = filepath.Clean(path)
	// #nosec G304 -- operator-configured database path (storage config/DSN); same target sql.Open opens next
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}
