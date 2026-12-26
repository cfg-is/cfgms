# The osquery module: which queries may run

The `osquery` module (`features/modules/extended/osquery`) runs read-only queries on a
device with the official osquery binary of one pinned release. This page describes the
rules that every query passes, how a query reaches a device and where each part lives in the
code.

**What works today.** A steward opens the live query stream and answers the queries of the
catalog, when the signed osquery bundle is installed in its module cache. `POST
/api/v1/osquery/query`, `cfg osquery query` and the web page give the rows. The path was run with
the real osquery binary on Linux only; the fleet suite in the merge queue
(`make test-e2e-fleet`) runs these live tests with the pinned release. The Windows and macOS code
is built and unit-tested; it was not run on a live host. A steward does not fetch the bundle by
itself for a query. Every role has a query set, but nothing enforces it yet. Free queries and the
use of osquery for DNA are not implemented.

## The rules do not trust the controller

The table review and the query check are compiled into both the controller and the steward. The
controller checks a query before it sends it, and the steward checks every query again before it
runs, because a controller or an administrator account can be compromised. A compromised controller
can then read what the safe tables show, and nothing else, through this path.

## The way of a query

1. The controller takes a catalog id and parameters (`catalog.go`), never SQL. Before it asks a
   steward it fills the entry with the parameters and runs `Check` once for each operating system
   in the fleet records of the targets. A steward without a known operating system gets no query and
   is `failed`. An entry can exist for some platforms only: `installed_packages` exists only for
   Linux.
2. `QuerySteward` (`features/controller/osquery`) takes only a `CheckedQuery`. It sends the SQL,
   the table names and a random request id on the stream the steward holds open. An answer
   counts only when it comes on the stream of that steward and with that request id, within 10
   seconds. Every other answer is dropped and its rows are not decoded.
3. The steward (`features/steward/client/osquery_stream.go`) runs `CheckQuery` on every request,
   looks up and verifies the installed bundle, and runs the query. While the stream lives, it
   gives exactly one answer for each request. When the stream ends first, the query is stopped and
   there is no answer; the controller reports a disconnected steward.

| Outcome of the steward | Meaning | Result in the API |
|---|---|---|
| `COMPLETE` | all rows | `answered` |
| `PARTIAL` | a limit cut the rows, the reason names it | `partial` |
| `REFUSED` | the check of the steward refused the query, or the request was not valid | `failed` |
| `BUSY` | another query runs, or 30 queries ran in the last minute | `failed` |
| `UNAVAILABLE` | no osquery bundle, or one that did not pass the check | `failed` |
| `FAILED` | the query did not run to its end | `failed` |

The rows travel as one JSON text, `{"columns":[...],"rows":[[...],...]}`, so that the column names
are sent once (`EncodeTable` and `DecodeTable` in `rows.go`). The controller does not trust that
text. An answer with more than 256 columns, an empty, repeated or longer than 128 bytes column name,
a row of another length than the columns, or more than the limits below is malformed: all of it is
refused and the steward is `failed`.

| Limit | Value | What happens |
|---|---|---|
| Rows of an answer | 5000 | the steward cuts, `partial` |
| Size of an answer | 4 MiB as sent | the steward cuts, `partial` |
| Rows of all stewards for one question | 32 MiB as the API returns them | the controller keeps the rows that fit, `partial`; the reason names the whole question |
| Rows of one steward in it | 8 MiB of the 32 | same; so one device cannot take the place of all others |
| Questions at the same time | 8 for each controller node | one more gets 503 `LIVE_QUERY_BUSY` and reaches no steward |
| Queries of one steward | one at a time, 30 in a minute | one more gets `BUSY` |
| Requests to one steward | 120 in a minute, refused ones too | one more ends the stream; the steward opens it again at its slowest pace |

The number of stewards that one question asks at the same time has no limit: a slow steward must
not make the others wait.

A reason that leaves the device is a fixed text for each kind of error. Only a refusal of the query
check says more: it names what is not allowed, such as a table or a word of the query. The text of
the runner, which can hold local paths, goes to the local log only. The steward logs each query with its
request id, at most 8 table names and their number, outcome, row count and duration, but neither the
SQL nor rows. What osquery prints on its error output can hold parts of the query, so an error says
only how many bytes it was.

When the certificate of a steward is revoked, the controller ends its open stream at the next check
(every 30 seconds). When a steward goes into report-only mode it closes the stream itself, so no
operator can query a locked host this way.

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
The process gets a private folder, a fixed argument list, an environment built from nothing, and the
query on its standard input.

The private folders lie in the work folder: `osquery` in the certificate store folder of the steward,
and `/Library/Application Support/cfgms/osquery` on macOS, where the store folder depends on `HOME`.
The work folder must not be a link, and only administrators may write in it. On Linux and macOS no
folder above it may be writable for others either (`CheckParents`), because who can write there can
put another folder in its place. On Windows the steward restricts its data folder at its start. The
steward removes the folders that a crashed run left before it opens the stream.

| Limit | Value | Linux | Windows | macOS |
|---|---|---|---|---|
| Time of the process | 8 s | process killed | process killed | process killed |
| Memory | 512 MiB | resource limit | measured every 100 ms, and a job object that allows 64 MiB more | measured every 100 ms |
| Temporary files | 64 MiB | resource limit for each file, sum measured | measured | measured |
| Output | 4 MiB | answer cut, marked partial | same | same |
| Rows | 5000 | answer cut, marked partial | same | same |

The measured sum of the temporary files also counts the output, so its bound is 68 MiB.

A process that cannot be measured any more is killed, and the error says that a limit could not be
applied. Before that the runner waits up to 1 second for its end, within the time limit: a process that
is ending can refuse the measurement before the system reports the end, and its exit state then names
the true reason. During that second the resource limits on Linux and the memory limit of the job object
on Windows still hold; a limit that is only measured does not.

A request has 9 seconds from its receipt, over the checks, the run and the wait for a killed process,
so that an answer reaches the controller within its 10 seconds. The process gets less than its 8
seconds when the checks before it were slow.

A process that does not end after a kill cannot block the caller: when the 9 seconds are over, at the
latest 5 seconds after the kill, `Run` returns `ErrStillRunning`. The runner then refuses every query with `ErrBusy` until that process has ended,
so there is never a second one. One steward has one `Runner`: `NewLocatedRunner` asks for the
installed bundle before each run (`FindInstalled`), so a new bundle is used without a restart.
A panic during a run becomes `ErrPanicked`, its process is killed and the runner is free again. The
texts of its errors can hold local paths and are for the local log; `errors.Is` tells a caller which
answer to give.

## A new osquery release

`scripts/osquery-release` builds the signed bundle from the official release files and writes
the table schema from the source archive. The steps are in its package comment.
