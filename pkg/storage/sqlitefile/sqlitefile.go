// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package sqlitefile holds what the controller-side SQLite open sites share: the
// owner-only file mode (Prepare) for every site and, for the sites that call
// Open, a lock wait on every pooled connection and a single-connection pin for an
// in-memory target. It is stateless and is not a storage provider.
package sqlitefile

import (
	"database/sql"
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
// would reach one connection only. An in-memory target (see IsMemoryDSN: an
// empty name, ":memory:", or a "file:" URI in which the last mode= parameter of
// the query, which ends at "#", is memory) is pinned to one connection (see
// pinToOneConnection); for an empty or ":memory:" name the caller's query is
// dropped. A bare path is always a file, whatever its query holds. A failure to
// open the first connection is returned here, not on first use.
func Open(dsnOrPath string) (*sql.DB, error) {
	dsn, inMemory := lockWaitDSN(dsnOrPath)
	if err := Prepare(dsn); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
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

// lockWaitDSN returns dsnOrPath carrying lockWaitPragma, and whether it names
// an in-memory database. A bare path stays bare: with a "file:" prefix SQLite
// would decode %XX and cut the name at "#", and open another file than the one
// Prepare created owner-only.
func lockWaitDSN(dsnOrPath string) (dsn string, inMemory bool) {
	if name := fileName(dsnOrPath); name == "" || name == ":memory:" {
		return "file::memory:?" + lockWaitPragma, true
	}
	sep := "?"
	if strings.Contains(dsnOrPath, "?") {
		sep = "&"
	}
	return dsnOrPath + sep + lockWaitPragma, IsMemoryDSN(dsnOrPath)
}

// IsMemoryDSN reports whether SQLite opens dsnOrPath as an in-memory database.
// These forms are in memory:
//   - an empty name or ":memory:", bare or behind "file:" (for example
//     ":memory:" and "file::memory:?cache=shared");
//   - a "file:" URI whose last mode= query parameter is exactly "memory" (for
//     example "file:x?mode=memory" and "file:x?cache=shared&mode=memory"); the
//     query starts after the first "?" and ends at the first "#".
//
// Every other DSN or path is a file. Text elsewhere (a directory named
// "mode=memory", a parameter after "#") does not count, and neither does the
// query of a bare path: the driver cuts that query off and opens the rest as a
// plain file name. Prepare and lockWaitDSN in this package, and the SQLite
// storage provider, all decide with this function, so they cannot disagree on
// which targets are files.
func IsMemoryDSN(dsnOrPath string) bool {
	if name := fileName(dsnOrPath); name == "" || name == ":memory:" {
		return true
	}
	return uriMode(dsnOrPath) == "memory"
}

// uriMode returns the value of the last mode= parameter of a "file:" URI, read
// as SQLite reads it: the query starts after the first "?", ends at the first
// "#", and a later parameter overrides an earlier one. It returns "" for a bare
// path or a URI without a mode= parameter.
func uriMode(dsnOrPath string) string {
	uri, ok := strings.CutPrefix(dsnOrPath, "file:")
	if !ok {
		return ""
	}
	uri, _, _ = strings.Cut(uri, "#")
	_, query, _ := strings.Cut(uri, "?")
	mode := ""
	for _, param := range strings.Split(query, "&") {
		if v, ok := strings.CutPrefix(param, "mode="); ok {
			mode = v
		}
	}
	return mode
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

// fileName returns the database name in dsnOrPath, without a "file:" (and then
// "//") prefix and without the query.
func fileName(dsnOrPath string) string {
	name := strings.TrimPrefix(dsnOrPath, "file:")
	if name != dsnOrPath {
		name = strings.TrimPrefix(name, "//")
	}
	if i := strings.IndexByte(name, '?'); i >= 0 {
		name = name[:i]
	}
	return name
}

// FilePath returns the file-system path of the database file that SQLite opens
// for dsnOrPath, cleaned: the name without a "file:" (and then "//") prefix and
// without the query. For a bare path that is the text before the first "?".
// Prepare creates the file at this path; callers that check where the file
// will live (a directory's existence or write access) use it so that they check
// the same file. It is meaningful only for a DSN that IsMemoryDSN reports as a
// file.
func FilePath(dsnOrPath string) string {
	return filepath.Clean(fileName(dsnOrPath))
}

// Prepare pre-creates the database file owner-only (0600) so that SQLite, which
// gives the -wal and -shm side files the main file's mode, never creates any of
// them world-readable. An existing file is left untouched. In-memory targets
// (see IsMemoryDSN: an empty name, ":memory:", or a "file:" URI in which the
// last mode= parameter of the query, which ends at "#", is memory) are ignored;
// every other DSN, a bare path with any query included, is a file. Call it
// immediately before sql.Open("sqlite", ...). Unix mode bits only; Windows ACLs
// are not handled here.
func Prepare(dsnOrPath string) error {
	if IsMemoryDSN(dsnOrPath) {
		return nil
	}
	path := FilePath(dsnOrPath)
	// #nosec G304 -- operator-configured database path (storage config/DSN); same target sql.Open opens next
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}
