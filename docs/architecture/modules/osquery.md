# The osquery module: which queries may run

The `osquery` module (`features/modules/extended/osquery`) runs read-only queries on a
device with the official osquery binary of one pinned release. This page describes the
rules that every query passes, how a query reaches a device and where each part lives in the
code.

**What works today.** A steward opens the live query stream and answers live questions,
when the signed osquery bundle is installed in its module cache: those over the live fact kinds, which
`cfg query` and the web page `/query` ask, and the raw queries of
`POST /api/v1/query/raw` (`cfg query raw` and the same page). The fleet suite in the merge queue
(`make test-e2e-fleet`) runs the live tests of the query runner and of the live fact kinds with the
pinned release, on Linux. No live test sends a query through `POST /api/v1/query/raw`, and this
repository has no record of a raw query on a Windows host. The live fact kinds were also asked of a
Windows Server host. The macOS code is built and unit-tested; it was not run on a live host, and
neither was a Windows client. A steward does not
fetch the bundle by itself for a query; an operator [gives it to the devices](../../administration/operator-credentials.md#devices-need-the-osquery-module-for-live-questions). `POST /api/v1/query` ([REST API](../../api/rest-api.md#questions-about-the-fleet))
asks fact kinds and enforces the fact kinds of the query sets. Its kinds `software` and
`firewall_state` answer for Windows devices from their DNA, without contacting them, and ask the
others when the kind has a query for the platform. `POST /api/v1/query/raw` takes a raw query over
the tables of the sets that allow one. The use of osquery for DNA is not implemented.

## The rules do not trust the controller

The table review and the query check are compiled into both the controller and the steward. The
controller checks a query before it sends it, and the steward checks every query again before it
runs, because a controller or an administrator account can be compromised. What each verdict means
through this path when that happens:

- **Safe tables:** a compromised controller can send any query over them that passes the query check.
- **Closed tables:** every steward refuses them, whoever asks and whatever is signed.
- **Risky tables:** the steward refuses them without an [opening](#the-opening-of-a-risky-table), the
  passkey signature of a person. So a stolen login, a stolen API key and everyone who cannot use
  the controller's signing key cannot open a risky table. A thief who runs
  the controller or has that key can: the list of the passkeys that count comes from the
  controller, signed with that key, so the thief can sign a list with a passkey of their own.

## The way of a query

1. `POST /api/v1/query` takes a fact kind and filters, never SQL. Only `POST /api/v1/query/raw`
   takes SQL, and checks it once for each distinct pair of operating system and allowed tables,
   with the openings of the risky ones, among the targets (`CheckRaw` in `features/controller/osquery`). For a fact kind, before the
   controller asks a steward it builds the `SELECT` of the kind for the operating system in the
   fleet record of each target and checks it once for each operating system (`LiveQuery`). A
   steward without a known operating system, or with one for which the kind has no query, gets no
   query and is `not_available`.
2. `QuerySteward` (`features/controller/osquery`) takes only a `CheckedQuery`. It sends the SQL,
   the table names and a random request id on the stream the steward holds open. For each risky
   table of the query it needs the [opening](#the-opening-of-a-risky-table), which it sends with the
   signed roster; without it nothing is sent. An answer
   counts only when it comes on the stream of that steward and with that request id, within 10
   seconds. Every other answer is dropped and its rows are not decoded.
3. The steward (`features/steward/client/osquery_stream.go`) verifies the openings in the request.
   When they are valid, or there are none, it runs `CheckQuery`, looks up and verifies the installed bundle, and runs the
   query. While the stream lives, it gives exactly one answer for each request. When the stream ends first, the query is stopped and
   there is no answer; the controller reports a disconnected steward.

### A query in a cluster

A steward holds its query stream with one controller node. When another node is asked and has no
stream of the steward, it finds the holding node in the steward-routing table and calls
`RunLiveQuery` of the internal delivery service there
([controller operating model](../controller-operating-model.md#cluster-command-delivery--routing-table--internal-rpc--outbox-adr-031-decision-3-issue-3764)).
Every node needs `internal_delivery_listen_addr` for this.

The holding node accepts the call only with the client certificate a controller node makes for
itself: its name is the ID of a cluster node, it carries the cluster node marker, and the signing
CA of the cluster issued it
([client certificates](../../security/certificate-architecture.md#client-purposeclient--certificatetypeclient-type2)).
The holding node trusts the asking node for who may ask (tenant, roles, query set), and itself
checks the marker, the membership, the lockdown and the query. It runs `CheckQuery` again, sends
the query on its own stream and never asks a third node. It takes the tables of the openings in the
request as opened, at most 4 openings of 16 KiB each and a roster of 1 MiB, and passes them on. It
does not verify their signature: the steward does. A query that passes and a refusal are kept
for one minute, so the same platform, tables, opened tables and SQL are checked once and not for each device. A
check that could not be made, such as one over its time limit, is made again for the next request;
the query is `failed` with "the query could not be checked, try again".

The holding node returns the answer of the steward without decoding the rows. The asked node checks
the answer as it checks one of its own stream, with the limits below. The 10 seconds run on the
asked node, and a caller that goes away ends the query on both nodes.

A node uses a read of the cluster membership again for 2 seconds, so a node that joins or leaves
is seen after that time at the latest. One read takes at most 2 seconds. When it fails, the node
finds no other node and refuses their calls until a read works.

When no node is found, or the holding node has no stream, the device is not connected for the
query. When the holding node cannot be asked or does not reply, the query is `failed` and the text
says so. A silent device has another text, "no answer in time": the holding node ends its wait
500 ms before the time of the request ends, so that this reply arrives.

The holding node logs one line at Info for each query it runs for another node: the ID of that
node, the steward and the operator, not the SQL. A node that cannot be asked, a refused caller, a
refused query, a query that failed for another reason and a failed membership read are logged at
most once a minute each.

A node has at most 256 queries open on other nodes at a time, over all questions, and at most 128
of them on one node, so one node that does not reply leaves half of the places for the others. One
more waits for a place, and is `failed` with "too many live questions to devices of other controller
nodes are running" when less than 1 of its 10 seconds is left. Devices that do not answer hold their
places until their time ends, so other devices of the same node can end with this text. A holding
node runs at most 1024 queries of other nodes at a time, 128 from each of 8 nodes, and refuses one
more at once; the asked node reports it with the same text. The asked node pings a connection that
is silent for 10 seconds during a call and closes it when no reply comes in 5 seconds.

| Outcome of the steward | Meaning | Result in the API |
|---|---|---|
| `COMPLETE` | all rows | `answered` |
| `PARTIAL` | a limit cut the rows, the reason names it | `partial` |
| `REFUSED` | the check of the steward refused the query, or the request was not valid | `failed` |
| `BUSY` | another query runs, or 30 queries ran in the last minute | `failed` |
| `UNAVAILABLE` | no osquery bundle, or one that did not pass the check | `failed` |
| `FAILED` | the query did not run to its end | `failed` |

The rows travel as one JSON text, `{"columns":[...],"rows":[[...],...]}`, so that the column names
are sent once (`EncodeTable` and `DecodeTable` in `rows.go`). The columns are sorted by name; they
do not keep the order of the `SELECT`. The controller does not trust that
text. An answer with more than 256 columns, an empty, repeated or longer than 128 bytes column name,
a row of another length than the columns, or more than the limits below is malformed: all of it is
refused and the steward is `failed`.

The query of a question with `greater` or `less` leaves out only the rows that fail for certain: a
cell of digits that is out of the range, or a version whose first number is. The steward sends the other
rows, and the controller compares them and counts those that are in no order
(`features/controller/osquery/filters.go`). Versions with another character than digits and dots come last
in the answer, so the limit on the rows cuts them first. Rows that the controller leaves out take nothing
of the limits for one question and for one steward in it.

| Limit | Value | What happens |
|---|---|---|
| Rows of an answer | 5000 | the steward cuts, `partial` |
| Size of an answer | 4 MiB as sent | the steward cuts, `partial` |
| Rows of all stewards for one question | 32 MiB as the API returns them | the controller keeps the rows that fit, `partial`; the reason names the whole question |
| Rows of one steward in it | 8 MiB of the 32 | same; so one device cannot take the place of all others |
| Questions at the same time | 8 for each controller node, raw queries at most 4 of them | one more gets 503 `QUERY_BUSY` and reaches no steward |
| Queries of one steward | one at a time, 30 in a minute | one more gets `BUSY` |
| Requests to one steward | 120 in a minute, refused ones too | one more ends the stream; the steward opens it again at its slowest pace |

The number of stewards that one question asks at the same time has no limit: a slow steward must
not make the others wait.

A reason that leaves the device is a fixed text for each kind of error. Only a refusal of the query
check or of an opening says more: it names what is not allowed, such as a table or a word of the
query. The text of the runner, which can hold local paths, goes to the local log only. The steward logs each query with its
request id, at most 8 table names and their number, the opened tables, outcome, row count and
duration, but neither the SQL nor rows. What osquery prints on its error output can hold parts of the query, so an error says
only how many bytes it was.

When the certificate of a steward is revoked, the controller ends its open stream at the next check
(every 30 seconds). When a steward goes into report-only mode it closes the stream itself, so no
operator can query a locked host this way.

## The opening of a risky table

An opening is the passkey signature of a person over one table, one query set and the tenant that owns
the set (`TableOpeningEnvelope` in `pkg/operatorpayload`). `OsqueryQueryRequest` has a field for
openings and one for the signed roster, the list of the passkeys that count. The steward refuses the
whole query, before the query check, when one opening in it

- comes with more than 3 others (a query reads at most 4 tables), or is the second one for its table,
- names a table that is not in `tables` of the request, or one that is closed on the device or has no
  review,
- is signed for another table, query set, tenant, nonce or expiry than it says,
- is signed with a passkey that the roster does not list, or whose account does not hold
  `rbac:open-risky-table` or does not cover both the tenant of the steward and the tenant that owns
  the set. `operator-payload:sign` does not count, and an opening authorizes no script, action,
  terminal or run.

It also refuses it when the roster is missing, longer than 1 MiB, older than 15 minutes or more than
2 minutes in the future, and when the steward is locked. The signer of the roster must chain to the
controller CA of the steward and be a signing certificate that the steward trusts for commands now. A
[retired certificate](../../security/certificate-rotation.md) that the steward has dropped signs no roster. When a signature or a roster does not
count, the controller learns only which table it was, and the cause is in the local log.

An opening serves many queries and has no end date: the expiry in it ends the signing ceremony. It no
longer counts with a roster that does not list the passkey with the permission any more. The steward
keeps no mark of the newest roster it saw for an opening, so an older one still counts until it is 15
minutes old. The steward cannot check three things, because nothing in the request proves them: whether the caller has the query set,
whether the set still has the opening, and whether the tenant of the set is above the tenant of the
steward. The roster entry proves only that the person who signed covers both tenants.

### Who opens a table

A person opens one table for one custom query set with a passkey, in the ceremony
[`open/begin` and `open/finish`](../../api/rest-api.md#query-sets). It takes the permission
`rbac:open-risky-table` for the tenant of the set. Only a person can do it: automation cannot, and an
agent account (`allow_software_authenticator`) cannot in any tenant, whatever permissions it has. The
roster gives an agent account no such grant, so a steward refuses its signature too. A shipped set never
holds an opening. Before the person signs, `begin` returns the
reason text of the table review for each platform on which the table is risky, the platforms on which
it is closed, and whether the set allows raw queries now. The signed bytes hold the table, the set and its tenant, and not the reason text.

The opening is stored with the set. An update of the set keeps the opening of a table that stays in the
set and removes that of a table that is left out. The openings are stored with the version of the set: a
controller of an earlier version that changes the set during an upgrade does not know them, and its
change closes the tables of the set.

An opening counts for every holder of the set, also one who gets the set or raw queries later, in the
tenant of the set and in every tenant below it. The administrators of a tenant below may give the set to
their own roles and accounts, agent accounts included. Whoever opens a table for a set of a tenant with
many below it opens it for all of them.

### Which opening a question uses

An opening serves raw queries only. No fact kind reads a table on a platform where it is risky. For each
tenant of the devices the controller takes the query sets that count there and allow raw queries; the own
set of an account counts in place of the sets of its roles. Of their openings it uses one that

- is for a table that the set still holds,
- is signed by an account that exists, is not disabled, is not an agent account and holds `rbac:open-risky-table` for the tenant
  of the set at this moment,
- is signed with a passkey that is still registered, and
- belongs to a set of the tenant of the device or of a tenant above it. The steward cannot check this.

One usable opening is enough when two sets open the same table. A table that is risky on every platform
and has no usable opening is not among the tables that the caller may read. A device gets the openings of
the tables of the query that are risky on its platform, and no others, with a roster that the controller
signs for the question. The roster names only the passkeys that signed
these openings, each with the tenants that the person covers. Like every signed roster it also holds the
revoked certificates of the fleet. When it is over the 1 MiB that a steward takes, the controller refuses
the question, writes the size to its log and asks nobody. The audit record of the
question, `fleet.question`, has `opened_tables`: each risky table that was read in the tenant of the
record and the query set that it was opened for.

### What the signature does not stop

The signature stops a stolen login, a stolen API key, a changed request, and everyone else who cannot use
the controller's signing key. It does not stop a thief who runs the controller: that thief can sign a
roster with a passkey of their own. A removed opening also stays a valid signature. The controller no
longer sends it, but a thief who can use the signing key and has a copy of the opening can send it as long
as they want. Only taking the passkey or the permission from the account keeps it out of the rosters that
an honest controller signs.

## A question of a workflow run

`AskForRun` (`osquery.RunAsker` in `features/controller/osquery`, implemented by the controller's
API server) answers a question for a workflow run or an agent run as `POST /api/v1/query` answers a
person. It has no HTTP route, and no workflow step calls it. Controller code that starts or carries
the run fills in the run, workflow, tenant and query set ids; only the question and its targets may
come from the input of the workflow. A run asks fact kinds only: there is no field for raw SQL.

- The query set is named by the run, with no default. It is a shipped set or one that a role of the
  run's tenant could name; a set that is not shipped is read from the store for each question.
- Only the devices of the run's own tenant are asked, never those of a tenant below it. A selector
  that names another tenant is refused, and a device id of another tenant counts as unknown.
- When the controller cannot read the stored DNA of a device, or the tags it keeps for a device, a
  selector that needs them cannot tell whether it matches. The answer then has a note with the
  number of these devices, one note for each of the two causes that occurs. A person gets at most 50
  ids for each cause in the headers
  [`X-Stewards-Undecided` and `X-Stewards-Undecided-Tags`](../../api/rest-api.md#undecided-stewards).
- Each workflow may ask 600 questions a minute in a tenant, the limit that the shipped role for
  agent accounts starts with. A changed role does not change it. It is counted apart from accounts,
  on all controller nodes that share a rate counter store, else on each node by itself. The alarm on
  unusual use names it as a workflow.
- The audit record, stored in the run's tenant before anything is asked, names the workflow, the run
  and the query set.
- A refusal is one of the errors of `runs.go`, told apart with `errors.Is`.

## Safe-table review

`tables.go` holds one entry for each table of the pinned release. An entry gives one of three
verdicts, from the strictest to the most open. A table with no entry is refused.

| Verdict | What happens |
|---|---|
| Closed | every query is refused, with the reason |
| Risky | a query is refused without an [opening](#the-opening-of-a-risky-table) for the table, which a person signs for one query set; the reason names what the table returns or does, and the catalog of the query sets lists it |
| Safe | a query of a caller whose set holds the table may use it |

A table is closed when it says nothing about the device here (event tables, which need event
collection; tables about the query tool, except `osquery_info`; `chocolatey_packages` and
`prometheus_metrics`, which lack their input here; `example`, which is no real table), when it sends a
request to a place or with text that the asker chooses (`curl`, `curl_certificate`,
`windows_eventlog`, `shadow`, `lxd_instance_config`, `lxd_instance_devices`, and `mdfind` and
`windows_search`, which pass the text to the search service of the device), or when it makes the device
write files or run code (`carves`; `windows_crashes`, which downloads debug symbols into a folder).
On Windows a path that the asker chooses can be a network path, and
the device would sign in to that machine, so `authenticode` and `ntfs_acl_permissions` are closed.

A table is risky when it returns secrets or free file content, reads a path that the asker chooses
on Linux or macOS, reads raw disk or process memory, acts on the device, asks the LXD service, the
metadata address of a cloud provider or a directory for all accounts, can search the network for
printers, or opens a path that a browser profile or, on Windows, any file or setting of a local user
names.

The entry of a table in `tables.go` applies to every platform that has it. A second list,
`platformReviews`, is stricter on one platform:

- **Windows, closed:** `file`, `hash`, `device_file`, `device_hash`, `device_partitions`,
  `yara_file` and `yara_process`, because the asker chooses the path or the files to read.
- **Windows, risky:** `npm_packages`, `python_packages`, `startup_items`, `user_ssh_keys`,
  `certificates`, `firefox_addons`, `vscode_extensions`, `jetbrains_plugins` and `ai_agent_skills`.
  They open a path from the registry of a user, or files in the folder of a user. On Windows such a
  path or a link can name another machine, and the device would sign in there. `ssh_configs` is
  risky on every platform and has this reason on Windows too. `ie_extensions`,
  `autoexec`, `programs` and `recent_files`, which exist only on Windows, are risky in the general list.
  `processes` stays safe, but a query may not read its columns `path` and `on_disk`, by name or with
  `SELECT *`: osquery looks for the program file only when a query reads one of them.
- **Linux, risky:** `groups` and `user_groups`. Without a condition they can ask the directory
  server for every account.

The general list has 295 tables: 198 safe, 54 risky and 43 closed. 65 tables are risky on at least
one platform; 11 of them are safe on another one. Counted over the tables that each platform has:

| Platform | Safe | Risky | Closed |
|---|---|---|---|
| Linux | 102 | 38 | 27 |
| macOS | 132 | 39 | 22 |
| Windows | 69 | 25 | 29 |

No safe table lets text of the asker choose a place on the network that the device contacts. A path
that the asker chooses in a risky table can lead to a network folder that the device mounts by itself
(automount). The reason of a table that opens such a path says so. The
operating system may ask the directory of a joined device for the name of an account; on Windows
osquery does this at every start. A question with a user or group number, for example over
`user_groups` or `user_ssh_keys`, can make the device ask its directory for that number too.
`shadow` passes on a user name and is closed.

An entry is `Private` when the table shows what a person did or keeps, or text in which people put
secrets, such as command lines, script text and URLs. `processes`, `launchd` and `services` show
command lines too and are not private, because basic facts need them.

Some columns steer what a table reads: a condition on `path`, for example, makes osquery read
that path. The review lists such columns as `NoName` (a query may not name them) or
`Accepted` (in a safe table they only pick rows that the table lists anyway; in a risky table the
reason of the table covers what they do). `NoName` also holds the columns with which text of the asker
would choose a network place in a risky table: `sigurl` of the YARA tables, `metadata_endpoint` of
`ycloud_instance_metadata` and `username` of `preferences`. A test compares the review with
the table definitions of the release and fails when a table, or a column that the release marks as steering, has no entry. A column
that may not even be read is `NoRead`: a query may not name it, and may not use `*` over its table.
A column that holds a number, but that osquery uses as text, is `Number`: `pid` in `processes`,
`process_open_files`, `process_open_sockets`, `process_memory_map`, `process_namespaces` and `process_envs`. A query
may name it only as a whole function argument, alone as a column of the result or of a subquery in `FROM`,
in `GROUP BY`, `ORDER BY` and `USING`, and in a comparison that stands where a condition starts, for example after `WHERE`, `ON`, `AND` or `(`: `=`, `<>`, `<` and the like with 1 to 18 digits
or another `pid`, `IN` with a list of such numbers, `IS NULL`, `IS NOT NULL`, and `GLOB` with a text. In a query with
`UNION`, `EXCEPT` or `INTERSECT` it may not be a column of the result, stand in `USING` or be compared with
another `pid`, and `*` is not allowed. `CAST(pid AS INTEGER)` is allowed wherever a value is.

A query set holds tables without a platform. It can hold a table that is safe on one platform and
risky or closed on another. The query check of the platform refuses it where it is closed, and where it is
risky without an opening. A table that is risky on every platform that has it can be in a set only with
an opening.

## Query check

`CheckQuery(platform, allowedTables, query, opened...)` returns a `CheckedQuery` or a refusal.
`opened` names the risky tables that are opened for the caller. The runner accepts only a
`CheckedQuery`. The rules are closed by default:

1. One `SELECT` of at most 8192 bytes, made of plain names, numbers, text in single quotes and
   a fixed list of signs. No comments, quoted names, semicolon, `WITH`, `NATURAL` or window
   functions. Keywords and functions come from fixed lists. At most 8 `SELECT`s in all
   (`maxSelects`) and 4 inside each other (`maxSelectDepth`), counted before SQLite sees the
   query: SQLite can compile a subquery twice for each level around it, and nothing can stop it.
2. Every table is reviewed as safe or risky, exists on the platform and is in the caller's set. A
   risky table is also in `opened`. A closed table is refused in every case.
3. No `NoName` column is named, not as an alias or as a text of the same spelling either.
4. A query over `file`, `hash`, `extended_attributes`, `yara_file`, `mdls`, `plist` or
   `signature` (`Paths` in the review) follows one more rule. On Linux and macOS osquery reads the
   text after `LIKE` on the path column as a file pattern, in which the system expands `~` and `{`.
   So each `LIKE` and `GLOB` of the query is followed by one text in single quotes that holds
   neither sign, and the expression does not continue after it (no `||`, `ESCAPE` or `COLLATE`).
   This holds for every `LIKE` and `GLOB`, whatever stands on its left. `=` and `IN` are free:
   osquery takes their paths as they are. Only `extended_attributes` on macOS also reads a
   `directory` that exists as the start of a pattern.
5. `yara_file`, `yara_process`, `magic`, `device_file`, `device_hash` and `device_partitions`
   (`Opens` in the review) open a path after `=` or `IN`, or a file that a YARA rule includes, without
   a look at the kind of file. After `LIKE`, `yara_file` takes only regular files. To open some device files acts on the device: a watchdog can restart
   it. So such a table is the only table of the query and stands in it once, the query has no `||`
   and no function that builds a text, and no text in it may name a file in a folder `dev` or
   `proc`. The three `device_` tables may name a disk, such as `/dev/sda` or `/dev/mapper/vg-root`.
   A YARA rule can still search for such a name as a regular expression, for example
   `/\/dev\/tcp/`. The check does not find a link with another name, or a rule file on the device,
   that leads to a device file.
6. SQLite compiles the query, without running it, against empty tables that have the real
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
the table schema from the source archive. The steps are in its package comment. `bundle` looks for
the name of each flag that the runner passes (`FlagNames`) in the binary of each platform and
refuses a binary without one: osquery ends with an error at a flag it does not know, and the
flags differ per platform.
