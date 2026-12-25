# The osquery module: which queries may run

The `osquery` module (`features/modules/extended/osquery`) is made to run read-only queries on a
device with the official osquery binary of one pinned release. This page describes the
rules of the package and where each rule lives in the code.

**What works today.** The table review, the query check, the limited runner and the bundle
tool are implemented and tested as a package. **Nothing in the product uses the check or the runner yet:**

- No steward contains the package or runs the module, so no steward checks or refuses a query today.
- No steward opens the live query stream, so `POST /api/v1/osquery/query` answers `not_connected`
  for every steward. The controller imports the package only for its query catalog
  (`catalog.go`). It does not call the query check.

## The rules must not trust the controller

This is a requirement for the steward side, which is not built yet. When a steward runs live
queries, it must contain the table review and the query check itself, and it must check every query
again before it runs, because a controller or an administrator account can be compromised. A
compromised controller could then read what the safe tables show, and nothing else, through this
path. The controller must check a query before it sends it. The package takes nothing from the
controller but the query, the platform and the list of allowed tables, so the same code can serve
both sides.

## Safe-table review

`tables.go` holds one entry for each table of the pinned release. An entry says that the
table is safe, or that it is blocked and why. A table with no entry is refused.

A table is blocked when it sends a request, needs a path or an address that the caller
chooses, returns secrets or free file content, opens a path that a file of a local user names,
reads raw disk or process memory, acts on the device, passes caller text into another query
language, or is filled only by event collection. 97 of the 295 tables are blocked everywhere. A
second list, `platformReviews`, is stricter on one platform:

- **Windows:** `npm_packages`, `python_packages`, `startup_items`, `user_ssh_keys`, `certificates`,
  `firefox_addons`, `vscode_extensions`, `jetbrains_plugins` and `ai_agent_skills`. They open a path from the
  registry of a user, or files in the folder of a user. On Windows such a path or a link can name another
  machine, and the device would sign in there. `ie_extensions`, `autoexec` and `recent_files`,
  which exist only on Windows, are blocked for the same reason. `programs` is blocked as well: the
  DNA of a Windows device holds its installed software, so no query is needed. `processes` stays open, but a query may not
  read its columns `path` and `on_disk`, by name or with `SELECT *`: osquery looks for the program file
  only when a query reads one of them.
- **Linux:** `groups` and `user_groups`. Without a condition they can ask the directory server for every
  account.

No safe table contacts an address, or passes on a text, that the caller chooses. The operating
system may ask the directory of a joined device for the name of an account; on Windows osquery
does this at every start. A question with a user or group number, for example over `user_groups` or
`user_ssh_keys`, can make the device ask its directory for that number too. `shadow` would pass on a
user name and is blocked.

An entry is `Private` when the table shows what a person did or keeps, or text in which people put
secrets, such as command lines, script text and URLs. `processes`, `launchd` and `services` show
command lines too and are not private, because basic facts need them.

Some columns steer what a table reads: a condition on `path`, for example, makes osquery read
that path. The review lists such columns as `NoName` (a query may not name them) or
`Accepted` (they only pick rows that the table lists anyway). A test compares the review with
the table definitions of the release and fails when a table, or a column that the release marks as steering, has no entry. A column
that may not even be read is `NoRead`: a query may not name it, and may not use `*` over its table.

## Query check

`CheckQuery(platform, allowedTables, query)` returns a `CheckedQuery` or a refusal. The runner
accepts only a `CheckedQuery`. The rules are closed by default:

1. One `SELECT` of at most 8192 bytes, made of plain names, numbers, text in single quotes and
   a fixed list of signs. No comments, quoted names, semicolon, `WITH`, `NATURAL` or window
   functions. Keywords and functions come from fixed lists. At most 8 `SELECT`s in all
   (`maxSelects`) and 4 inside each other (`maxSelectDepth`), counted before SQLite sees the
   query: SQLite can compile a subquery twice for each level around it, and nothing can stop it.
2. Every table is reviewed as safe, exists on the platform and is in the caller's set.
3. No `NoName` column is named, not as an alias or as a text of the same spelling either.
4. SQLite compiles the query, without running it, against empty tables that have the real
   columns. The compiled program may open at most four tables and nothing else.

## Runner

`Runner.Run` is the only code that starts osquery. Before each start the bundle passes the
trust gate, only administrators can write in its folder, that folder holds only files the bundle
lists, and the binary has the SHA-256 that is compiled in for the release, in every trust mode.
The work folder must not be a link, and only administrators may write in it. The process gets a private folder, a fixed
argument list, an environment built from nothing, and the query on its standard input.

| Limit | Value | Linux | Windows | macOS |
|---|---|---|---|---|
| Time | 8 s | process killed | process killed | process killed |
| Memory | 512 MiB | resource limit | measured every 100 ms, and a job object that allows 64 MiB more | measured every 100 ms |
| Temporary files | 64 MiB | resource limit for each file, sum measured | measured | measured |
| Output | 4 MiB | answer cut, marked partial | same | same |
| Rows | 5000 | answer cut, marked partial | same | same |

The measured sum of the temporary files also counts the output, so its bound is 68 MiB.

A process that does not end after a kill cannot block the caller: after 5 s `Run` returns
`ErrStillRunning`. The runner then refuses every query with `ErrBusy` until that process has ended,
so there is never a second one. The texts of its errors can hold local paths and are for the
local log; `errors.Is` tells a caller which answer to give.

## A new osquery release

`scripts/osquery-release` builds the signed bundle from the official release files and writes
the table schema from the source archive. The steps are in its package comment.
