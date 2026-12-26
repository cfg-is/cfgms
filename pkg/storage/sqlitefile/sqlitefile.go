// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package sqlitefile holds what the controller-side SQLite open sites share: the
// owner-only file mode (Prepare) for every site, the time a connection waits for a
// lock (LockWait), a transaction that takes the write lock before it reads
// (InImmediateTx), the directory of SQLite's temporary files (TempDir) and, for the
// sites that call Open, a single-connection pin for an in-memory target. It keeps no
// state but a mutex, and is not a storage provider.
//
// Nothing in the controller process may open and close a database file, or its -wal or
// -shm file, that a pool has open: not to create it, check it, measure it or copy it. On
// Linux and macOS the locks of SQLite are POSIX advisory locks, which belong to the process
// and the file and not to the handle, so closing any handle of the file drops the locks of
// every pool of the process on it (https://www.sqlite.org/howtocorrupt.html, section 2.2).
// Another program that then opens the database takes itself for its only user and deletes
// the write-ahead log when it closes it. The pools go on writing to the deleted log: their
// writes report success and are lost, and the file can end up damaged. Use os.Stat, which
// opens nothing, or a statement on a pool.
package sqlitefile

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

// LockWait is how long a connection to the controller's database file waits for a lock
// before its statement fails with SQLITE_BUSY. The run store compacts the file while the
// controller runs (features/controller/run) and holds the write lock meanwhile, for
// minutes on a large file, so every pool on the file waits longer than that. A statement
// whose context ends earlier fails at that time: a write that must not wait this long
// gets a context with a deadline. One that takes effect at that very time is reported as
// failed too. A transaction that has read before it writes does not
// wait at all; see InImmediateTx.
const LockWait = 10 * time.Minute

// LockWaitPragma is the DSN parameter that sets LockWait on every connection of a pool.
// A PRAGMA run through the pool would reach one connection only.
func LockWaitPragma() string {
	return fmt.Sprintf("_pragma=busy_timeout(%d)", LockWait.Milliseconds())
}

// Open opens dsnOrPath with the "sqlite" driver and returns a pinged pool.
// The database file is pre-created owner-only (see Prepare). Every pooled
// connection waits up to LockWait for a lock. An in-memory target (see IsMemoryDSN: an
// empty name, ":memory:", or a "file:" URI in which the last mode= parameter of
// the query, which ends at "#", is memory) is pinned to one connection (see
// pinToOneConnection); for an empty or ":memory:" name the caller's query is
// dropped. A bare path is always a file, whatever its query holds. A failure to
// open the first connection is returned here, not on first use.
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

// lockWaitDSN returns dsnOrPath carrying LockWaitPragma, and whether it names
// an in-memory database. A bare path stays bare, so SQLite opens it as written;
// with a "file:" prefix SQLite would read it as a URI, decode %XX and cut the
// name at "#".
func lockWaitDSN(dsnOrPath string) (dsn string, inMemory bool) {
	// A name fileName refuses is not in memory: Prepare returns the error.
	if name, err := fileName(dsnOrPath); err == nil && (name == "" || name == ":memory:") {
		return "file::memory:?" + LockWaitPragma(), true
	}
	sep := "?"
	if strings.Contains(dsnOrPath, "?") {
		sep = "&"
	}
	return dsnOrPath + sep + LockWaitPragma(), IsMemoryDSN(dsnOrPath)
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
	if name, err := fileName(dsnOrPath); err == nil && (name == "" || name == ":memory:") {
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

// errAuthority is returned for a "file:" URI authority that SQLite refuses.
// errNUL is returned for a "file:" name that decodes to a NUL byte: SQLite
// silently ends the name there, so the open is refused instead of guessing the
// file SQLite would use.
var (
	errAuthority = errors.New("sqlitefile: a file: URI authority other than localhost is not supported")
	errNUL       = errors.New("sqlitefile: a file: URI name that decodes to a NUL byte is not supported")
)

// fileName returns the name of the file SQLite opens for dsnOrPath.
//
// modernc.org/sqlite hands a DSN that starts with "file:" to sqlite3_open_v2
// whole, with SQLITE_OPEN_URI, so SQLite reads it as a URI filename
// (https://www.sqlite.org/uri.html), and fileName reads it the same way: after
// "file://" the authority runs to the next "/", and an empty or "localhost"
// authority is dropped while any other one is an error; the name ends at the
// first "?" or "#"; then each "%" followed by two hex digits is decoded (so a
// decoded "?" or "#" stays in the name), and a decoded NUL byte is an error.
// Any other DSN is cut at the first "?" (the driver strips that query and hands
// SQLite the rest as a plain file name) and taken as written.
func fileName(dsnOrPath string) (string, error) {
	rest, isURI := strings.CutPrefix(dsnOrPath, "file:")
	if !isURI {
		name, _, _ := strings.Cut(dsnOrPath, "?")
		return name, nil
	}
	if afterSlashes, ok := strings.CutPrefix(rest, "//"); ok {
		authority, _, _ := strings.Cut(afterSlashes, "/")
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
// name to that byte, as SQLite does for a URI filename. A "%" without two hex
// digits stays as written; net/url would reject it, so it is not used here. A
// name that decodes to a NUL byte is refused with errNUL.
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

// FilePath returns the file-system path of the database file that SQLite opens
// for dsnOrPath, cleaned (see fileName): for a "file:" URI the name read as
// SQLite reads a URI filename, with the authority dropped, cut at the first "?"
// or "#" and %XX decoded; for a bare path the text before the first "?", as
// written. Prepare(dsnOrPath) creates the file at FilePath(dsnOrPath); callers
// that check where the file will live (a directory's existence or write access) use it so that they
// check the same file. It is meaningful only for a DSN that IsMemoryDSN reports
// as a file. For a "file:" URI that Prepare refuses (an authority other than
// localhost, a name that decodes to a NUL byte) it returns "".
func FilePath(dsnOrPath string) string {
	name, err := fileName(dsnOrPath)
	if err != nil {
		return ""
	}
	return filepath.Clean(name)
}

// Prepare pre-creates the database file owner-only (0600) so that SQLite, which
// gives the -wal and -shm side files the main file's mode, never creates any of
// them world-readable. The file is the one SQLite opens for dsnOrPath (see
// fileName): a "file:" DSN is resolved as a URI filename, so a %XX escape, a
// "#" or a "//localhost" authority names the same file for both. A "file:" DSN
// with an authority SQLite refuses, or with a name that decodes to a NUL byte,
// is an error and no file is created. An existing file is left untouched; on Unix it
// is not even opened, which would drop the locks of the pools on it (see the package
// comment). One that this process may not read and write is an error, because SQLite would
// open it read-only and report nothing. In-memory targets
// (see IsMemoryDSN: an empty name, ":memory:", or a "file:" URI in which the
// last mode= parameter of the query, which ends at "#", is memory) are ignored;
// every other DSN, a bare path with any query included, is a file. Call it
// immediately before sql.Open("sqlite", ...) with the same DSN (PrepareAndOpen
// does both). Unix mode bits only; Windows ACLs are not handled here.
func Prepare(dsnOrPath string) error {
	if IsMemoryDSN(dsnOrPath) {
		return nil
	}
	name, err := fileName(dsnOrPath)
	if err != nil {
		return err
	}
	return createOrCheck(filepath.Clean(name))
}

// createMu serialises createOrCheck. A caller opens its pool only after createOrCheck has
// returned, so no pool of this process has the file open while the handle that created it
// is still to be closed.
var createMu sync.Mutex

// createOrCheck creates the file at path owner-only, or checks an existing one. The open
// follows a symlink that points to no file and creates its target; with O_EXCL it would
// fail there. If another process creates the file between the check and the open, closing it
// here drops none of the locks of that process. A pool of this process can create it there
// only when the database was deleted under it, and is then lost anyway.
func createOrCheck(path string) error {
	createMu.Lock()
	defer createMu.Unlock()
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// #nosec G304 -- operator-configured database path (storage config/DSN); same target sql.Open opens next
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return err
		}
		return f.Close()
	case err != nil:
		return err
	case info.IsDir():
		return &fs.PathError{Op: "open", Path: path, Err: syscall.EISDIR}
	}
	return checkReadWrite(path)
}
