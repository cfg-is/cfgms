// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package cmd implements the CLI commands for cfg
package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/cfgis/cfgms/pkg/operatorpayload"
	"github.com/spf13/cobra"
)

const (
	// operatorEnvelopeExpiry bounds the validity window of a client-signed
	// operator command envelope (Issue #3694). Inline commands execute
	// immediately, so a short, fixed window is deliberate — it is not a
	// user-configurable flag.
	operatorEnvelopeExpiry = 5 * time.Minute

	// operatorNonceBytes is the raw byte length of a generated envelope nonce,
	// before hex-encoding. Must be at least 16 per Issue #3694's AC.
	operatorNonceBytes = 16
)

var (
	stewardURL              string
	stewardTLSInsecure      bool
	stewardServerName       string
	stewardStatusJSONOutput bool
	stewardDNAAttribute     string
	stewardDNAJSONOutput    bool
	stewardModulesJSON      bool
)

var (
	stewardLogsTail   int
	stewardLogsSince  string
	stewardLogsLevel  string
	stewardLogsModule string
	stewardLogsJSON   bool
)

var stewardMoveToTenant string

var (
	stewardMoveJSONOutput         bool
	stewardDecommissionJSONOutput bool
)

// stewardYes is the persistent --yes/-y flag shared across the steward command
// tree. It suppresses the multi-host confirmation prompt for mutating verbs but
// never suppresses the 0-match fail-fast error (see confirmMultiHost).
var stewardYes bool

// stewardCmd is the parent command for steward subcommands.
var stewardCmd = &cobra.Command{
	Use:   "steward",
	Short: "Manage registered stewards",
	Long: `Commands for inspecting and managing stewards registered with the controller.

Every subcommand accepts the same selector grammar. See docs/administration/cli-selectors.md
for the full grammar reference, per-shell quoting rules, and worked examples.

Quick reference:
  web-01              exact hostname match (case-insensitive)
  'web-*'             hostname glob (must quote to prevent shell expansion)
  acme-corp/web-01    host in a child tenant (/ or \ separator, both accepted)
  os:linux            attribute filter (os, platform, arch, tag, dna.<key>)
  'os:linux tag:prod' AND composition (space-separated terms, must quote)
  id:steward-abc123   exact steward ID
  all                 every steward in the caller's authorized subtree`,
}

// stewardListCmd lists stewards registered with the controller.
// An optional selector argument limits output to matching stewards via
// POST /api/v1/fleet/resolve; without an argument the full fleet is listed
// via GET /api/v1/stewards (backward compatible).
var stewardListCmd = &cobra.Command{
	Use:   "list [selector]",
	Short: "List registered stewards",
	Long: `Display stewards registered with the controller.

Without a selector, prints the full fleet via GET /api/v1/stewards.
With a selector, resolves matching stewards via POST /api/v1/fleet/resolve
and prints only those that match. A selector that matches no stewards is an
error; use "all" to match every steward in the caller's authorized subtree.

A steward that registered and never opened its control connection is listed as
"registered (never connected)", with the time it registered and how long it has
waited in place of LAST SEEN.

Use this command as the dry-run before any mutating verb — it is read-only.
It also shows deregistered and revoked stewards, which exec, run-command,
run-script, upgrade, service and process never target.

Examples:
  # List all stewards
  cfg steward list

  # Exact hostname match (no quotes needed for a bare hostname)
  cfg steward list web-01

  # Hostname glob (must quote so the shell does not expand *)
  cfg steward list 'web-*'

  # Exact hostname in a child tenant
  cfg steward list acme-corp/web-01

  # Glob in a child tenant (must quote: contains both / and *)
  cfg steward list 'acme-corp/web-*'

  # Attribute filters
  cfg steward list os:linux
  cfg steward list 'os:linux arch:amd64'
  cfg steward list 'os:linux tag:prod'
  cfg steward list 'dna.role:db'

  # All stewards in a child tenant
  cfg steward list acme-corp/all

  # Whole fleet
  cfg steward list all`,
	Args: cobra.MaximumNArgs(1),
	RunE: runStewardList,
}

// ---------------------------------------------------------------------------
// Package-level variables for steward run subcommands.
// ---------------------------------------------------------------------------

var (
	stewardRunTarget       string
	stewardRunScript       string
	stewardRunVersion      string
	stewardRunParams       []string
	stewardRunWait         bool
	stewardRunSkipOffline  bool
	stewardRunWaitTimeout  time.Duration
	stewardRunShell        string
	stewardRunResultDevice string
	stewardRunTenant       string
	stewardRunOrigin       string
)

// Package-level vars for steward exec. Declared separately from run-command
// vars so the two commands cannot share state.
var (
	stewardExecCommand    string
	stewardExecShell      string
	stewardExecTimeout    time.Duration
	stewardExecJSONOutput bool
)

var (
	stewardRunScriptJSONOutput  bool
	stewardRunCommandJSONOutput bool
)

// runWaitPollInterval is the delay between status polls in the --wait loop.
// Overridable in tests to avoid real sleeps.
var runWaitPollInterval = 5 * time.Second

// ---------------------------------------------------------------------------
// Run subcommand definitions
// ---------------------------------------------------------------------------

var stewardRunScriptCmd = &cobra.Command{
	Use:   "run-script",
	Short: "Run a library script against matching stewards",
	Long: `Run one exact version of a library script now on the stewards --target
matches, and print the run ID.

The run goes through the one-step workflow the controller derives from the script
version (script-run-<script id>, numbered as the script version): cfg reads its state,
signs the run, executes it at that exact version with --target and each --param as run
inputs, and waits, at most a minute, for the execution to name the run it started. Read the run with 'cfg steward run-status', 'run-result' and
'run-cancel' as any other run.

A script version runs now only when a person published it or approved it with a
tap. When it has not been, nothing is run and cfg says so: a person with
script:publish publishes the version with 'cfg script publish', or a person
approves it (script approvals), then runs it. Running is one act; nothing is
saved or published at run time.

Every run is signed by you over the exact run: the script, its parameters and the
stewards --target matched. The signature is made with your operator signing
credential ('cfg credential request-signing-cert'; --signing-credential picks one),
with no browser tap. With --passkey it is made by a passkey from the software
authenticator --authenticator names instead. cfg checks the envelope the
controller built before signing it, and prints any script default it also covers.

--target selects stewards inside the run tenant: your own, or the one --tenant
names. It never names a tenant itself. The controller names the run tenant when
cfg reads the script's run state; the preview, the confirm count, the stewards cfg
signs for and the --json entries are that tenant's stewards only. Matched stewards
of other tenants (for example a client tenant below yours) are left out: cfg prints
on stderr how many, and that --tenant <tenant> runs the script there. When no
steward of the run tenant matches, cfg refuses before anything runs, with the same
hint. A device of another tenant that --target names by id (id:, or a bare steward
ID) is not left out: the controller refuses a run that names one, so cfg refuses it
before the confirm and before anything runs, says how many named devices belong to
another tenant, and that --tenant <tenant>, or leaving them out of --target, runs
it. cfg counts only the devices it can run on: a named device of another tenant that
is deregistered or revoked is dropped before the preview and is not counted as named.
When no other match is left, or what is left is refused as above, cfg refuses; when
cfg goes ahead with the run tenant's other matches (or without a preview, when it may
not list stewards), the controller refuses the run instead, before anything runs.
A controller that does not name the run tenant leaves, without --tenant, the
preview unfiltered and these refusals to the controller; with --tenant cfg keeps
the matches whose tenant ID is the --tenant value as given. A --param value is used as given; a
parameter you do not give is filled per device from its DNA binding, then its
dna_path, then its default.

Permissions: workflow:execute and operator-payload:sign in the run tenant are all
the run itself needs; steward:list is for the preview. Without steward:list the
matched stewards cannot be listed for the confirm: pass --yes to run without the
preview, or cfg refuses before anything runs. cfg then signs for the devices the
controller resolved and prints how many. Reading the run's execution for its run ID needs
workflow:read; without it cfg prints the execution ID and says the run started
(exit 0; --json gives an empty run_id), and --wait, with --json too, prints no results
and returns an error that says the run started and that following it needs workflow:read.

--json without --wait prints an array with one entry per matched steward ({"key", "success",
"payload": {"run_id", "execution_id"}}). When the stewards could not be listed,
the array has one entry whose key is the --target selector as given.
'cfg script list' lists the library for picking with workflow:execute or script:admin.

Exits immediately (async) by default. Use --wait to block until the run ends and
print its results as 'cfg steward run-result' does: who signed the run, the job
table, and per device the exit code, the output and the error text. With --wait
--json the progress goes to stderr and the array is printed when the run has ended,
with one entry per job: its payload also has exit_code (null when the script reported
none), output, stderr, status, result_code, result_detail and, when there is one,
note. A device cfg could not list has its ID as key, and a matched steward the run
has no job for has an error and no payload.
With --wait the exit status is 0 only when the run ends completed with every job
completed and a job for every matched steward, and non-zero otherwise, after the
results are printed. When the run has not ended within --wait-timeout, cfg prints no
results and the error names the run; the run goes on.

Examples:
  # Exact hostname target (bare token, no quotes needed)
  cfg steward run-script --target web-01 --script my-script --version 1.2.0

  # Sign with a passkey from a software authenticator
  cfg steward run-script --target web-01 --script my-script --version 1.2.0 --passkey --authenticator agent-1

  # Hostname glob — all hosts starting with 'web-' (must quote)
  cfg steward run-script --target 'web-*' --script my-script --version 1.2.0 --yes

  # A device of a child tenant: name the tenant with --tenant
  cfg steward run-script --tenant acme-corp --target web-01 --script my-script --version 1.2.0

  # The script id is held by two libraries of the chain: name the one meant
  cfg steward run-script --target web-01 --script my-script --version 1.2.0 --origin msp-a

  # Attribute filter with a parameter
  cfg steward run-script --target os:linux --script my-script --version 1.2.0 --param env=prod

  # Wait for completion with a custom timeout
  cfg steward run-script --target 'os:linux tag:prod' --script my-script --version 1.2.0 --wait --wait-timeout 10m

  # Wait, and read the results as JSON
  cfg steward run-script --target web-01 --script my-script --version 1.2.0 --wait --json`,
	RunE: runRunScript,
}

var stewardRunCommandCmd = &cobra.Command{
	Use:   "run-command <inline-content-or-file>",
	Short: "Run an inline command against matching stewards",
	Long: `Sign and submit an inline command or script file to matching stewards.

The argument is treated as a file path if the path exists on disk; otherwise
it is used as the inline script body. Content is base64-encoded and signed with
a dedicated payload-signing credential before transmission — a private key
generated locally by cfg and never transmitted, distinct from the admin bundle
used for mTLS transport authentication. The controller never holds this
signing key at any point.

Requires an active session or admin bundle for the API connection (--bundle or
CFGMS_ADMIN_BUNDLE), and a payload-signing credential for the signature — run
'cfg credential request-signing-cert' first if none exists.

Prints the run ID and exits by default. With --wait (unless --json is given with
--target, which prints the run ID and returns at once) it blocks until the run
ends; the exit status is then 0 only when the run ends completed with every
job completed, and non-zero otherwise (a failed or cancelled run, or a job that
did not complete), after the status lines are printed.

With --skip-offline nothing is queued for a matched steward whose fleet status is
offline (lost, dormant, archived or registered). Each one is named on stderr. When
every matched steward is offline no run is created and the command fails. A
deregistered or revoked steward is never a target, with or without the flag.

Examples:
  # Inline command to a single host by bare hostname
  cfg steward run-command --shell bash --target web-01 "echo hello"

  # Inline command to a hostname glob (must quote glob; requires --yes)
  cfg steward run-command --shell bash --target 'web-*' "echo hello" --yes

  # Script file to a child-tenant host (forward slash, no quotes needed)
  cfg steward run-command --shell bash --target acme-corp/web-01 ./scripts/deploy.sh

  # Attribute filter
  cfg steward run-command --shell bash --target os:linux ./scripts/deploy.sh --yes`,
	Args: cobra.ExactArgs(1),
	RunE: runRunCommand,
}

var stewardExecCmd = &cobra.Command{
	Use:   "exec <selector>",
	Short: "Execute an ad-hoc command on matching stewards",
	Long: `Sign and submit an inline command to matching stewards and display the result.

The argument is a selector identifying which stewards to target — a bare
hostname, id:, glob, or attribute filter. The command is submitted as a signed
inline script and dispatched to every steward the selector matches, except a
deregistered or revoked one, which can never receive it.
The CLI blocks until all jobs reach a terminal state. --timeout is the execution
timeout on the steward (default 5m, allowed range 1s to 60m); the CLI waits that
long plus a dispatch margin.

Requires an active session or admin bundle for the API connection (--bundle or
CFGMS_ADMIN_BUNDLE), and a payload-signing credential for the signature — run
'cfg credential request-signing-cert' first if none exists.

The --shell flag is required. Allowed values: bash, sh (Unix); powershell, pwsh,
cmd (Windows); pwsh is also valid on Unix (PowerShell Core is cross-platform).
"powershell" targets Windows PowerShell 5.1 (powershell.exe) and requires no
PowerShell Core install. There is no automatic fallback between shells — pick
the one installed on the target host.

With --passkey the command is signed by a passkey instead of the X.509 signing
credential: the controller issues the envelope to sign, and the software
authenticator named by --authenticator signs it. The command runs under the
steward's default execution context. See docs/administration/steward-management.md.

Each steward's block shows its exit code and output. A job the controller ended
without a result from the steward, or that was cancelled, shows "Result:" with the
same text as 'cfg steward run-result' in place of an exit code. A job's stderr
is printed to cfg's stderr under "=== <steward> stderr ===",
with control characters other than newline, carriage return and tab, and Unicode
bidirectional controls, replaced by '?'. Output and stderr are each capped at 64 KB
per steward in the CLI display; past the cap a truncation warning is printed to
stderr. --json carries exit_code, output, stderr, status, result_code and
result_detail per steward, unaltered.

Exit status: 0 only when every matched steward's job completed and the run ended
completed. Otherwise, after every block (or the whole JSON) is printed, cfg exits
non-zero: a job that failed, was cancelled or refused, a steward with no job
record, or a run that did not end completed. The command's own exit code on the
steward is shown, not passed through.

Examples:
  # Exact hostname (bare token) — single-host, no confirmation prompt
  cfg steward exec web-01 --command "hostname" --shell bash

  # Sign with a passkey from a software authenticator
  cfg steward exec web-01 --command "hostname" --shell bash --passkey --authenticator agent-1

  # Hostname glob — fan out to all hosts starting with 'web-' (must quote; requires --yes)
  cfg steward exec 'web-*' --command "uptime" --shell bash --yes

  # Exact hostname in a child tenant
  cfg steward exec acme-corp/web-01 --command "uname -r" --shell bash

  # Glob in a child tenant with tenant-path scoping (must quote)
  cfg steward exec 'acme-corp/web-*' --command "df -h" --shell bash --yes

  # Attribute filter: all Linux stewards (requires --yes)
  cfg steward exec os:linux --command "uname -r" --shell bash --yes

  # Explicit steward ID
  cfg steward exec id:steward-abc123 --command "uptime" --shell bash --timeout 10m

  # JSON output keyed by hostname#steward-id
  cfg steward exec web-01 --command "uptime" --shell bash --json`,
	Args: cobra.ExactArgs(1),
	RunE: runRunCommandSingle,
}

var stewardRunStatusCmd = &cobra.Command{
	Use:   "run-status <run-id>",
	Short: "Show status of a run",
	Long: `Display the status and job counts for a run.

Examples:
  cfg steward run-status 550e8400-e29b-41d4-a716-446655440000`,
	Args: cobra.ExactArgs(1),
	RunE: runRunStatus,
}

var stewardRunResultCmd = &cobra.Command{
	Use:   "run-result <run-id>",
	Short: "Show the result, output and error text of each job of a run",
	Long: `Display per-steward job details for a completed or in-progress run: who signed a
person's run, a table of the jobs, and then one block per device with its exit code,
its output and its error text. A job with a result code (the controller refused it, for
example, or it expired) or that was cancelled shows "Result:" and the reason in place
of the exit code, a script that failed without an exit code (it timed out, for
example) shows "Failed with no exit code", and a job that has not ended shows "No
result yet:" and its status.

Use --device to filter output to a single steward; a device the run has no job for is
an error.

The output and the error text are indented by two spaces. Windows line ends are shown
as plain ones, and every other control character except newline and tab, and every
Unicode bidirectional control, is shown as '?'. Each text is cut at 64 KB, and a line
then says how much is shown. -o json prints one object with the run and its jobs, and
holds both texts unaltered and as long as the controller has them (exit_code is null
when the script reported none). The steward itself keeps at most 1 MB of a script's
output and error text together, the output first: the text it cut ends with "[output
truncated at 1 MB]", and when that is the output, the error text is not kept.

The RESULT column shows the controller's text for a job's outcome when it sends
one (for example "expired, not run"), else the CLI's words for the result code.

Examples:
  cfg steward run-result 550e8400-e29b-41d4-a716-446655440000
  cfg steward run-result 550e8400-e29b-41d4-a716-446655440000 --device steward-abc
  cfg steward run-result 550e8400-e29b-41d4-a716-446655440000 -o json`,
	Args: cobra.ExactArgs(1),
	RunE: runRunResult,
}

var stewardRunCancelCmd = &cobra.Command{
	Use:   "run-cancel <run-id>",
	Short: "Cancel a run",
	Long: `Cancel all pending and running jobs within a run.

Examples:
  cfg steward run-cancel 550e8400-e29b-41d4-a716-446655440000`,
	Args: cobra.ExactArgs(1),
	RunE: runRunCancel,
}

// stewardMoveCmd moves one or more stewards to a different tenant via the controller REST API.
var stewardMoveCmd = &cobra.Command{
	Use:   "move <selector>",
	Short: "Move matching stewards to a different tenant",
	Long: `Move one or more stewards to a different tenant.

The selector is resolved against the fleet before any mutation occurs. A selector
that matches more than one steward triggers the --yes confirmation gate; a
single-match selector proceeds without prompting.

Post-move, each steward is subject to the DESTINATION tenant's refresh policy and
module/publisher trust configuration. Trust is never resolved from the old
(source-tenant, device-key) pair — identity continuity is preserved while the
trust context changes immediately to the destination tenant.

Requires an admin bundle with mTLS access (Tier-3 endpoint).

Examples:
  # Exact hostname (bare token) — single-host, no confirmation prompt
  cfg steward move web-01 --to-tenant dest-tenant

  # Exact hostname in a child tenant
  cfg steward move acme-corp/web-01 --to-tenant acme-corp/us-east

  # Hostname glob — all hosts starting with 'web-' (must quote; requires --yes)
  cfg steward move 'acme-corp/web-*' --to-tenant acme-corp/us-east --yes

  # All stewards in a child tenant (requires --yes)
  cfg steward move acme-corp/all --to-tenant acme-corp/us-east --yes

  # Attribute filter with JSON output
  cfg steward move os:linux --to-tenant dest-tenant --yes --json`,
	Args: cobra.ExactArgs(1),
	RunE: runStewardMove,
}

// stewardDecommissionCmd permanently decommissions one or more stewards from the fleet.
var stewardDecommissionCmd = &cobra.Command{
	Use:   "decommission <selector>",
	Short: "Decommission matching stewards from the fleet",
	Long: `Mark one or more stewards as deregistered after their hosts or VMs have been torn down.

This does not remove any software. On a device that still runs, the agent stays installed
and can go on applying the configuration it received last, until it restarts. After the
decommission the controller refuses it, so no command reaches it. To remove the agent, first run
"cfgms-steward uninstall --purge --all" on the device (on Windows from a copy of the
program outside its install folder), then decommission the steward.

The selector is resolved against the fleet before any mutation occurs. A selector
that matches more than one steward triggers the --yes confirmation gate; a
single-match selector proceeds without prompting.

Requires an admin mTLS certificate. Records are retained in durable storage
for audit but no longer appear in cfg steward list. Any active connections are dropped.

Examples:
  # Exact hostname (bare token) — single-host, no confirmation prompt
  cfg steward decommission web-01

  # Exact hostname in a child tenant
  cfg steward decommission acme-corp/web-01

  # Hostname glob — all hosts starting with 'decom-' (must quote; requires --yes)
  cfg steward decommission 'decom-*' --yes

  # Tag filter — all stewards carrying the 'decom' tag (requires --yes)
  cfg steward decommission 'tag:decom' --yes

  # All stewards in a child tenant with JSON output (requires --yes)
  cfg steward decommission acme-corp/all --yes --json`,
	Args: cobra.ExactArgs(1),
	RunE: runStewardDecommission,
}

// decommissionKeepsSoftwareNote follows the decommissioned stewards in the text output.
const decommissionKeepsSoftwareNote = `Decommission does not remove software: on a device that still runs, the agent stays installed
and can go on applying its last configuration until it restarts. To remove it, run on the device:
cfgms-steward uninstall --purge --all (on Windows from a copy outside the install folder)`

// decommissionRefusal words the controller's refusal to decommission the steward. A 503 is
// the fleet store, unless the controller says that it accepts no changes at the moment.
func decommissionRefusal(client *APIClient, resp *http.Response, stewardID string) error {
	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("steward %s not found", stewardID)
	case http.StatusForbidden:
		return fmt.Errorf("decommission requires an admin mTLS certificate")
	case http.StatusServiceUnavailable:
		if peekAPIErrorCode(resp) == "CHANGES_PAUSED" {
			return client.parseError(resp)
		}
		return fmt.Errorf("fleet store unavailable; retry later")
	default:
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("API request failed: %s - %s", resp.Status, string(body))
	}
}

func runStewardDecommission(_ *cobra.Command, args []string) error {
	selector := args[0]

	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	matches, err := resolveOrFailFast(context.Background(), client, selector)
	if err != nil {
		return err
	}

	if err := confirmMultiHost(matches, stewardYes); err != nil {
		return err
	}

	results, overallErr := fanOutConcurrent(context.Background(), matches,
		func(ctx context.Context, s StewardInfo) (json.RawMessage, error) {
			resp, err := client.doRequest(ctx, http.MethodDelete, "/api/v1/stewards/"+s.ID, nil)
			if err != nil {
				return nil, fmt.Errorf("failed to decommission steward: %w", err)
			}
			defer func() { _ = resp.Body.Close() }()

			if resp.StatusCode != http.StatusOK {
				return nil, decommissionRefusal(client, resp, s.ID)
			}
			return json.RawMessage(`{"status":"decommissioned"}`), nil
		})

	if stewardDecommissionJSONOutput {
		entries := keyedOutput(matches, results)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(entries); err != nil {
			return err
		}
		return overallErr
	}

	printDecommissionResults(matches, results)

	// For single-host failure, surface the specific per-steward error from RunE
	// (cobra prints it) — preserves the pre-selector single-ID error semantics.
	if overallErr != nil && len(matches) == 1 {
		for _, r := range results {
			if r.Err != nil {
				return r.Err
			}
		}
	}
	return overallErr
}

// printDecommissionResults prints one line per decommissioned steward, then the note that
// the software stays on the devices. The error of a refused steward goes to stderr when
// there are several stewards; the caller returns the error of a single one.
func printDecommissionResults(matches []StewardInfo, results map[string]fanOutResult) {
	decommissioned := false
	for _, m := range matches {
		key := stewardKey(m)
		if err := results[key].Err; err != nil {
			if len(matches) > 1 {
				fmt.Fprintf(os.Stderr, "error: %s: %v\n", key, err)
			}
			continue
		}
		fmt.Printf("Steward %s decommissioned.\n", m.ID)
		decommissioned = true
	}
	if decommissioned {
		fmt.Println(decommissionKeepsSoftwareNote)
	}
}

// stewardLogsCmd pulls recent log entries from one or more stewards via the controller REST API.
var stewardLogsCmd = &cobra.Command{
	Use:   "logs <selector>",
	Short: "Pull recent log entries from stewards matching a selector",
	Long: `Pull recent log entries from the controller's log-pull endpoint for every steward the selector matches.

Note: Log pull is not yet available. Collect logs directly from the steward host.

Examples:
  # Exact hostname (bare token, no quotes needed)
  cfg steward logs web-01

  # Exact hostname in a child tenant
  cfg steward logs acme-corp/web-01

  # Hostname glob — all hosts starting with 'web-' (must quote)
  cfg steward logs 'web-*' --tail 20

  # Attribute filter with options
  cfg steward logs os:linux --tail 50 --level WARN

  # Single host with time filter
  cfg steward logs web-01 --since 1h --module file`,
	Args: cobra.ExactArgs(1),
	RunE: runStewardLogs,
}

func runStewardMove(_ *cobra.Command, args []string) error {
	selector := args[0]

	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	matches, err := resolveOrFailFast(context.Background(), client, selector)
	if err != nil {
		return err
	}

	if err := confirmMultiHost(matches, stewardYes); err != nil {
		return err
	}

	results, overallErr := fanOutConcurrent(context.Background(), matches,
		func(ctx context.Context, s StewardInfo) (json.RawMessage, error) {
			reqBody, err := json.Marshal(map[string]string{"new_tenant_id": stewardMoveToTenant})
			if err != nil {
				return nil, fmt.Errorf("failed to encode request: %w", err)
			}

			resp, err := client.doRequest(ctx, http.MethodPost, "/api/v1/stewards/"+s.ID+"/move", bytes.NewReader(reqBody))
			if err != nil {
				return nil, fmt.Errorf("failed to move steward: %w", err)
			}
			defer func() {
				if err := resp.Body.Close(); err != nil {
					fmt.Fprintf(os.Stderr, "failed to close response body: %v\n", err)
				}
			}()

			body, err := io.ReadAll(resp.Body)
			if err != nil {
				return nil, fmt.Errorf("failed to read response: %w", err)
			}

			switch resp.StatusCode {
			case http.StatusForbidden:
				return nil, fmt.Errorf("move denied: insufficient scope to move steward %s to tenant %s", s.ID, stewardMoveToTenant)
			case http.StatusNotFound:
				return nil, fmt.Errorf("steward %s not found", s.ID)
			case http.StatusOK:
				// handled below
			default:
				return nil, fmt.Errorf("API request failed: %s - %s", resp.Status, string(body))
			}

			var apiResp struct {
				Data struct {
					StewardID      string `json:"steward_id"`
					TenantID       string `json:"tenant_id"`
					PreviousTenant string `json:"previous_tenant"`
					Status         string `json:"status"`
				} `json:"data"`
			}
			if err := json.Unmarshal(body, &apiResp); err != nil {
				return nil, fmt.Errorf("failed to parse response: %w", err)
			}

			payload, err := json.Marshal(apiResp.Data)
			if err != nil {
				return nil, fmt.Errorf("failed to marshal result: %w", err)
			}
			return payload, nil
		})

	if stewardMoveJSONOutput {
		entries := keyedOutput(matches, results)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(entries); err != nil {
			return err
		}
		return overallErr
	}

	for _, m := range matches {
		key := stewardKey(m)
		r := results[key]
		if r.Err != nil {
			// Multi-host: print per-steward errors to stderr so partial failures
			// are visible while the generic overallErr signals the non-zero exit.
			// Single-host: skip printing here; the specific error is returned below.
			if len(matches) > 1 {
				fmt.Fprintf(os.Stderr, "error: %s: %v\n", key, r.Err)
			}
			continue
		}

		var d struct {
			StewardID      string `json:"steward_id"`
			TenantID       string `json:"tenant_id"`
			PreviousTenant string `json:"previous_tenant"`
			Status         string `json:"status"`
		}
		if err := json.Unmarshal(r.Payload, &d); err != nil {
			fmt.Fprintf(os.Stderr, "error: %s: failed to parse result: %v\n", key, err)
			continue
		}

		switch d.Status {
		case "no_change":
			fmt.Printf("Steward %s is already in tenant %s (no change)\n", m.ID, d.TenantID)
		case "moved":
			fmt.Printf("Steward %s moved to tenant %s (was: %s)\n", m.ID, d.TenantID, d.PreviousTenant)
		default:
			fmt.Printf("Steward %s: status=%s tenant=%s\n", m.ID, d.Status, d.TenantID)
		}
	}

	// For single-host failure, surface the specific per-steward error from RunE
	// (cobra prints it) — preserves the pre-selector single-ID error semantics.
	if overallErr != nil && len(matches) == 1 {
		for _, r := range results {
			if r.Err != nil {
				return r.Err
			}
		}
	}
	return overallErr
}

// logsNotImplementedPayload is the sentinel returned by the fan-out action when a
// steward reports 501 (log pull not yet available). It lets the output phase
// distinguish "not implemented" from a genuine read failure without forcing a
// non-zero exit — matching the pre-selector single-ID behaviour.
var logsNotImplementedPayload = json.RawMessage(`{"status":"not_implemented"}`)

func runStewardLogs(_ *cobra.Command, args []string) error {
	selector := args[0]

	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	matches, err := resolveOrFailFast(context.Background(), client, selector)
	if err != nil {
		return err
	}

	v := url.Values{}
	v.Set("tail", fmt.Sprintf("%d", stewardLogsTail))
	if stewardLogsSince != "" {
		v.Set("since", stewardLogsSince)
	}
	if stewardLogsLevel != "" {
		v.Set("level", stewardLogsLevel)
	}
	if stewardLogsModule != "" {
		v.Set("module", stewardLogsModule)
	}
	queryStr := v.Encode()

	results, overallErr := fanOutConcurrent(context.Background(), matches,
		func(ctx context.Context, s StewardInfo) (json.RawMessage, error) {
			path := "/api/v1/stewards/" + s.ID + "/logs?" + queryStr
			resp, err := client.Get(ctx, path)
			if err != nil {
				return nil, fmt.Errorf("failed to fetch logs: %w", err)
			}
			defer func() {
				if err := resp.Body.Close(); err != nil {
					fmt.Fprintf(os.Stderr, "failed to close response body: %v\n", err)
				}
			}()

			if resp.StatusCode == http.StatusNotFound {
				return nil, fmt.Errorf("steward %s not found", s.ID)
			}
			if resp.StatusCode == http.StatusNotImplemented {
				return logsNotImplementedPayload, nil
			}
			if resp.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(resp.Body)
				return nil, fmt.Errorf("API request failed: %s - %s", resp.Status, string(body))
			}

			body, err := io.ReadAll(resp.Body)
			if err != nil {
				return nil, fmt.Errorf("failed to read response: %w", err)
			}
			return body, nil
		})

	if stewardLogsJSON {
		entries := keyedOutput(matches, results)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(entries); err != nil {
			return err
		}
		return overallErr
	}

	for _, m := range matches {
		key := stewardKey(m)
		r := results[key]
		if r.Err != nil {
			if len(matches) > 1 {
				fmt.Fprintf(os.Stderr, "error: %s: %v\n", key, r.Err)
			}
			continue
		}

		if len(matches) > 1 {
			fmt.Printf("=== %s ===\n", key)
		}

		var statusCheck struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(r.Payload, &statusCheck) == nil && statusCheck.Status == "not_implemented" {
			fmt.Println("Log pull not yet available for this steward. Collect logs directly from the host.")
			continue
		}

		var apiResp struct {
			Lines []struct {
				Timestamp string `json:"timestamp"`
				Level     string `json:"level"`
				Module    string `json:"module"`
				Message   string `json:"message"`
			} `json:"lines"`
		}
		if err := json.Unmarshal(r.Payload, &apiResp); err != nil {
			fmt.Fprintf(os.Stderr, "error: %s: failed to parse response: %v\n", key, err)
			continue
		}

		for _, line := range apiResp.Lines {
			fmt.Printf("%s [%s] [%s] %s\n", line.Timestamp, line.Level, line.Module, line.Message)
		}
	}

	if overallErr != nil && len(matches) == 1 {
		for _, r := range results {
			if r.Err != nil {
				return r.Err
			}
		}
	}
	return overallErr
}

// stewardTLSInsecureUsage is the --tls-insecure help text of most cfg steward verbs.
const stewardTLSInsecureUsage = "Skip TLS verification (env: CFGMS_TLS_INSECURE)"

// addStewardConnFlags registers the controller connection flags of the cfg steward
// verbs (--url, --tls-insecure, --server-name) on each command. The verbs share one
// set of variables; insecureUsage is the help text of --tls-insecure.
func addStewardConnFlags(insecureUsage string, cmds ...*cobra.Command) {
	for _, c := range cmds {
		c.Flags().StringVar(&stewardURL, "url", "", "Controller API URL")
		c.Flags().BoolVar(&stewardTLSInsecure, "tls-insecure", false, insecureUsage)
		c.Flags().StringVar(&stewardServerName, "server-name", "", "Override TLS server name for certificate verification")
	}
}

func init() {
	addStewardConnFlags("Skip TLS verification (development only, env: CFGMS_TLS_INSECURE)",
		stewardListCmd, stewardStatusCmd, stewardDNACmd, stewardModulesCmd)
	addStewardConnFlags(stewardTLSInsecureUsage,
		stewardRunScriptCmd, stewardRunCommandCmd, stewardExecCmd, stewardRunStatusCmd, stewardRunResultCmd,
		stewardRunCancelCmd, stewardLogsCmd, stewardMoveCmd, stewardDecommissionCmd)

	stewardStatusCmd.Flags().BoolVar(&stewardStatusJSONOutput, "json", false, "Emit JSON output instead of human-readable text")

	stewardDNACmd.Flags().StringVar(&stewardDNAAttribute, "attribute", "", "Return a single attribute value by key (for scripted probes)")
	stewardDNACmd.Flags().BoolVar(&stewardDNAJSONOutput, "json", false, "Emit JSON output instead of human-readable text")

	// run-script flags
	stewardRunScriptCmd.Flags().StringVar(&stewardRunTarget, "target", "", "Fleet selector inside the run tenant (required; e.g. os:linux, tag:prod)")
	stewardRunScriptCmd.Flags().StringVar(&stewardRunScript, "script", "", "Script ID from the controller library")
	stewardRunScriptCmd.Flags().StringVar(&stewardRunVersion, "version", "", "Exact script version to run (required)")
	stewardRunScriptCmd.Flags().StringArrayVar(&stewardRunParams, "param", nil, "Parameter key=value (repeatable)")
	stewardRunScriptCmd.Flags().BoolVar(&stewardRunWait, "wait", false, "Block until the run ends and print its results")
	stewardRunScriptCmd.Flags().BoolVar(&stewardRunSkipOffline, "skip-offline", false, "Not available for a library script (refused)")
	_ = stewardRunScriptCmd.Flags().MarkHidden("skip-offline")
	stewardRunScriptCmd.Flags().DurationVar(&stewardRunWaitTimeout, "wait-timeout", 5*time.Minute, "Maximum time to wait when --wait is set")
	stewardRunScriptCmd.Flags().StringVar(&stewardRunTenant, "tenant", "", "Tenant to run in: your own (the default) or one below it")
	stewardRunScriptCmd.Flags().StringVar(&stewardRunOrigin, "origin", "", "Tenant whose script library is meant, when more than one library of the chain holds the script")
	stewardRunScriptCmd.Flags().BoolVar(&stewardRunScriptJSONOutput, "json", false, "Emit keyed-by-steward JSON: the run ID, and with --wait the results of the run")

	// run-command flags
	stewardRunCommandCmd.Flags().StringVar(&signingCredentialSelector, "signing-credential", "", signingCredentialFlagUsage)
	stewardRunCommandCmd.Flags().StringVar(&stewardRunTarget, "target", "", "Fleet selector (e.g. os:linux, group:prod)")
	stewardRunCommandCmd.Flags().StringVar(&stewardRunShell, "shell", "", "Shell to use (bash, sh, powershell, pwsh, cmd)")
	stewardRunCommandCmd.Flags().StringArrayVar(&stewardRunParams, "param", nil, "Parameter key=value (repeatable)")
	stewardRunCommandCmd.Flags().BoolVar(&stewardRunWait, "wait", false, "Block until all jobs reach terminal state")
	stewardRunCommandCmd.Flags().BoolVar(&stewardRunSkipOffline, "skip-offline", false, "Skip offline stewards instead of queuing for them")
	stewardRunCommandCmd.Flags().DurationVar(&stewardRunWaitTimeout, "wait-timeout", 5*time.Minute, "Maximum time to wait when --wait is set")
	stewardRunCommandCmd.Flags().BoolVar(&stewardRunCommandJSONOutput, "json", false, "Emit keyed-by-steward JSON dispatch results (requires --target)")

	// exec flags (single-steward ad-hoc run)
	stewardExecCmd.Flags().StringVar(&signingCredentialSelector, "signing-credential", "", signingCredentialFlagUsage)
	stewardExecCmd.Flags().StringVar(&stewardExecCommand, "command", "", "Command to execute on the steward (inline string or file path)")
	stewardExecCmd.Flags().StringVar(&stewardExecShell, "shell", "", "Shell to use (bash, sh, powershell, pwsh, cmd)")
	stewardExecCmd.Flags().DurationVar(&stewardExecTimeout, "timeout", defaultStewardExecTimeout, "Execution timeout for the command on the steward (the CLI waits this long plus a dispatch margin)")
	stewardExecCmd.Flags().BoolVar(&stewardExecJSONOutput, "json", false, "Emit JSON job record instead of plain output")

	// run-result flags
	stewardRunResultCmd.Flags().StringVar(&stewardRunResultDevice, "device", "", "Filter output to a single device ID")

	// modules flags
	stewardModulesCmd.Flags().BoolVar(&stewardModulesJSON, "json", false, "Emit JSON output instead of human-readable text")

	// logs flags
	stewardLogsCmd.Flags().IntVar(&stewardLogsTail, "tail", 100, "Number of log lines to return (1-1000)")
	stewardLogsCmd.Flags().StringVar(&stewardLogsSince, "since", "", "Return logs from this duration ago (e.g. 1h, 30m)")
	stewardLogsCmd.Flags().StringVar(&stewardLogsLevel, "level", "", "Filter by log level (DEBUG, INFO, WARN, ERROR)")
	stewardLogsCmd.Flags().StringVar(&stewardLogsModule, "module", "", "Filter by module name")
	stewardLogsCmd.Flags().BoolVar(&stewardLogsJSON, "json", false, "Emit raw JSON output instead of human-readable text")

	// move flags (Issue #2342, #2444)
	stewardMoveCmd.Flags().StringVar(&stewardMoveToTenant, "to-tenant", "", "Destination tenant ID (required)")
	stewardMoveCmd.Flags().BoolVar(&stewardMoveJSONOutput, "json", false, "Emit keyed-by-steward JSON results")
	if err := stewardMoveCmd.MarkFlagRequired("to-tenant"); err != nil {
		panic(err)
	}

	// decommission flags (Issue #2408, #2444)
	stewardDecommissionCmd.Flags().BoolVar(&stewardDecommissionJSONOutput, "json", false, "Emit keyed-by-steward JSON results")

	// --yes/-y is a persistent flag on the steward command tree so it is
	// accepted (and inert where irrelevant) by every subcommand. Mutating
	// verbs call confirmMultiHost which checks this flag.
	stewardCmd.PersistentFlags().BoolVarP(&stewardYes, "yes", "y", false,
		"Skip confirmation prompts for multi-host mutating commands")

	stewardCmd.AddCommand(stewardListCmd)
	stewardCmd.AddCommand(stewardStatusCmd)
	stewardCmd.AddCommand(stewardDNACmd)
	stewardCmd.AddCommand(stewardModulesCmd)
	stewardCmd.AddCommand(stewardMoveCmd)
	stewardCmd.AddCommand(stewardDecommissionCmd)
	stewardCmd.AddCommand(stewardRunScriptCmd)
	stewardCmd.AddCommand(stewardRunCommandCmd)
	stewardCmd.AddCommand(stewardExecCmd)
	stewardCmd.AddCommand(stewardRunStatusCmd)
	stewardCmd.AddCommand(stewardRunResultCmd)
	stewardCmd.AddCommand(stewardRunCancelCmd)
	stewardCmd.AddCommand(stewardLogsCmd)

	// upgrade subcommands
	stewardUpgradeCmd.Flags().StringVar(&stewardURL, "url", "", "Controller API URL")
	stewardUpgradeCmd.Flags().StringVar(&stewardUpgradeVersion, "version", "", "Target steward version (required)")
	stewardUpgradeCmd.Flags().StringVar(&stewardUpgradePlatform, "platform", "", "Target platform (e.g. linux, windows; auto-detected if omitted)")
	stewardUpgradeCmd.Flags().StringVar(&stewardUpgradeArch, "arch", "", "Target architecture (e.g. amd64, arm64; auto-detected if omitted)")
	stewardUpgradeCmd.Flags().BoolVar(&stewardUpgradeWait, "wait", false, "Block until all stewards reach a terminal state")
	stewardUpgradeCmd.Flags().DurationVar(&stewardUpgradeWaitTimeout, "wait-timeout", 2*time.Minute, "Maximum time to wait when --wait is set")
	stewardUpgradeCmd.Flags().BoolVar(&stewardUpgradeJSONOutput, "json", false, "Emit keyed-by-steward JSON dispatch results")

	stewardUpgradeStatusCmd.Flags().StringVar(&stewardURL, "url", "", "Controller API URL")
	stewardUpgradeStatusCmd.Flags().StringVar(&stewardUpgradeID, "upgrade-id", "", "Upgrade record ID to query directly")

	stewardUpgradeRollbackCmd.Flags().StringVar(&stewardURL, "url", "", "Controller API URL")
	stewardUpgradeRollbackCmd.Flags().StringVar(&stewardUpgradeID, "upgrade-id", "", "Upgrade record ID to roll back")
	stewardUpgradeRollbackCmd.Flags().StringVar(&stewardUpgradeToVersion, "to-version", "", "Target version (default: the version the steward ran before the upgrade)")

	stewardCmd.AddCommand(stewardUpgradeCmd)
	stewardUpgradeCmd.AddCommand(stewardUpgradeStatusCmd)
	stewardUpgradeCmd.AddCommand(stewardUpgradeRollbackCmd)

	// Refresh management subcommands (Issue #2097).
	stewardCmd.AddCommand(refreshCmd)
}

// getStewardClient creates an API client using an active session or an admin mTLS bundle.
func getStewardClient() (*APIClient, error) {
	apiURL := strings.TrimSuffix(stewardURL, "/")
	if apiURL == "" {
		apiURL = os.Getenv("CFGMS_API_URL")
	}

	tlsInsecure := stewardTLSInsecure
	if !tlsInsecure {
		tlsInsecure = os.Getenv("CFGMS_TLS_INSECURE") == "true"
	}
	serverName := stewardServerName

	return requireSessionOrBundleClient(apiURL, tlsInsecure, serverName)
}

// stewardEntry is a local representation of a steward from the API response.
type stewardEntry struct {
	ID            string                `json:"id"`
	Status        string                `json:"status"`
	LastSeen      time.Time             `json:"last_seen"`
	Version       string                `json:"version"`
	HealthReasons []stewardHealthReason `json:"health_reasons,omitempty"`
	TamperCodes   []string              `json:"tamper_codes,omitempty"`
	// NeverConnected is nil for a steward that has connected, and from a controller of a
	// version that does not send it.
	NeverConnected *stewardNeverConnected `json:"never_connected,omitempty"`
	// DNAUnreadable reports that the controller cannot read the stored DNA of the steward.
	DNAUnreadable bool `json:"dna_unreadable,omitempty"`
	DNA           *struct {
		Hostname string `json:"hostname"`
	} `json:"dna,omitempty"`
}

// stewardHealthReason is one machine-readable reason a steward reports a
// non-healthy status, as returned by the controller.
type stewardHealthReason struct {
	Component string `json:"component"`
	Code      string `json:"code"`
	Message   string `json:"message,omitempty"`
}

// stewardNeverConnected describes a steward that registered and has not opened its
// control connection, as returned by the controller.
type stewardNeverConnected struct {
	RegisteredAt   time.Time  `json:"registered_at"`
	WaitingSeconds int64      `json:"waiting_seconds"`
	LastAttemptAt  *time.Time `json:"last_attempt_at,omitempty"`
}

// describe renders when the steward registered and how long it has waited.
func (n *stewardNeverConnected) describe() string {
	return fmt.Sprintf("registered %s, waiting %s",
		n.RegisteredAt.Format("2006-01-02 15:04:05"), formatWaiting(n.WaitingSeconds))
}

// formatWaiting renders a number of seconds with its two largest units from days, hours
// and minutes, leaving out a zero one (for example "2h5m", "3d", "45s").
func formatWaiting(seconds int64) string {
	switch {
	case seconds < 60:
		return fmt.Sprintf("%ds", max(seconds, 0))
	case seconds < 3600:
		return fmt.Sprintf("%dm", seconds/60)
	case seconds < 86400:
		return joinUnits(seconds/3600, "h", seconds%3600/60, "m")
	default:
		return joinUnits(seconds/86400, "d", seconds%86400/3600, "h")
	}
}

func joinUnits(major int64, majorUnit string, minor int64, minorUnit string) string {
	if minor == 0 {
		return fmt.Sprintf("%d%s", major, majorUnit)
	}
	return fmt.Sprintf("%d%s%d%s", major, majorUnit, minor, minorUnit)
}

// formatReasonsColumn renders the REASONS list column: the first reason code,
// followed by "+N" when more are reported, or "-" when there are none.
func formatReasonsColumn(reasons []stewardHealthReason) string {
	if len(reasons) == 0 {
		return "-"
	}
	if len(reasons) == 1 {
		return sanitizeTerminal(reasons[0].Code)
	}
	return fmt.Sprintf("%s +%d", sanitizeTerminal(reasons[0].Code), len(reasons)-1)
}

// stewardStatusCmd shows detailed status for every steward a selector matches.
var stewardStatusCmd = &cobra.Command{
	Use:     "status <selector>",
	Aliases: []string{"get"},
	Short:   "Show detailed status for stewards matching a selector",
	Long: `Display full details for every steward the selector matches.

For a steward that registered and never opened its control connection, shows when
it registered, how long it has waited and its last reported attempt ("unknown"
when none was reported), with "never" as Last Seen.

Prints labelled fields including id, status, last_seen, version, launcher
(the supervising launcher version, or its hash when the launcher is too old to
report a version), launcher change (pending, committed or rolled back, with the
target version, when the steward reported one), launcher target (the launcher
version declared to the steward, when it reported one) and launcher error (why
placing the declared launcher failed, when the steward reported a failure),
hostname, OS,
connection state, health reasons (component, code and message of each), and
other available metadata. With --json, emits a
keyed-by-steward JSON array (one entry per matched steward).

Each steward also shows its compliance status and any resources that its last
run failed to apply ("data.compliance" in --json). Reading these needs the
steward:read-compliance permission; without it the rest of the status is shown.

Examples:
  # Exact hostname match (bare token, no quotes needed)
  cfg steward status web-01

  # Exact hostname in a child tenant
  cfg steward status acme-corp/web-01

  # Hostname glob — all hosts starting with 'web-' (must quote)
  cfg steward status 'web-*'

  # Glob in a child tenant (must quote)
  cfg steward status 'acme-corp/web-*'

  # Attribute filter: all Linux stewards
  cfg steward status os:linux

  # Exact steward ID
  cfg steward status id:steward-abc123

  # JSON output keyed by hostname#steward-id
  cfg steward status 'os:linux tag:prod' --json

  # With explicit controller URL
  cfg steward status web-01 --url=https://controller.example.com`,
	Args: cobra.ExactArgs(1),
	RunE: runStewardStatus,
}

// stewardDNACmd shows the DNA snapshot for every steward a selector matches.
var stewardDNACmd = &cobra.Command{
	Use:   "dna <selector>",
	Short: "Show DNA snapshot for stewards matching a selector",
	Long: `Display the most recent DNA snapshot for a steward registered with the controller.

Use --attribute to retrieve a single dotted-path attribute value for scripted probes.
Use --json to write the raw API response body to stdout.

Examples:
  # Exact hostname (bare token, no quotes needed)
  cfg steward dna web-01

  # Exact hostname in a child tenant
  cfg steward dna acme-corp/web-01

  # Hostname glob — all hosts starting with 'db-' (must quote)
  cfg steward dna 'db-*'

  # All Linux stewards in a child tenant
  cfg steward dna 'acme-corp/os:linux'

  # Show full DNA as raw JSON
  cfg steward dna web-01 --json

  # Retrieve a single attribute value (exits non-zero if not present)
  cfg steward dna web-01 --attribute os`,
	Args: cobra.ExactArgs(1),
	RunE: runStewardDNA,
}

// stewardDNAInfo is a local representation of the DNA snapshot returned by the API.
type stewardDNAInfo struct {
	Hostname     string            `json:"hostname"`
	OS           string            `json:"os"`
	Architecture string            `json:"architecture"`
	CollectedAt  string            `json:"collected_at"`
	Attributes   map[string]string `json:"attributes,omitempty"`
}

func runStewardDNA(_ *cobra.Command, args []string) error {
	selector := args[0]

	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	matches, err := resolveOrFailFast(context.Background(), client, selector)
	if err != nil {
		return err
	}

	results, overallErr := fanOutConcurrent(context.Background(), matches,
		func(ctx context.Context, s StewardInfo) (json.RawMessage, error) {
			path := "/api/v1/stewards/" + s.ID + "/dna"
			if stewardDNAAttribute != "" {
				path += "?attribute=" + url.QueryEscape(stewardDNAAttribute)
			}

			resp, err := client.Get(ctx, path)
			if err != nil {
				return nil, fmt.Errorf("failed to fetch steward DNA: %w", err)
			}
			defer func() {
				if err := resp.Body.Close(); err != nil {
					fmt.Fprintf(os.Stderr, "failed to close response body: %v\n", err)
				}
			}()

			if resp.StatusCode == http.StatusNotFound {
				if stewardDNAAttribute != "" {
					return nil, fmt.Errorf("attribute %q not found for steward %s", stewardDNAAttribute, s.ID)
				}
				return nil, fmt.Errorf("steward %s not found or has no DNA snapshot", s.ID)
			}
			if resp.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(resp.Body)
				return nil, fmt.Errorf("API request failed: %s - %s", resp.Status, string(body))
			}

			body, err := io.ReadAll(resp.Body)
			if err != nil {
				return nil, fmt.Errorf("failed to read response: %w", err)
			}
			return body, nil
		})

	if stewardDNAJSONOutput {
		entries := keyedOutput(matches, results)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(entries); err != nil {
			return err
		}
		return overallErr
	}

	for _, m := range matches {
		key := stewardKey(m)
		r := results[key]
		if r.Err != nil {
			if len(matches) > 1 {
				fmt.Fprintf(os.Stderr, "error: %s: %v\n", key, r.Err)
			}
			continue
		}

		// --attribute: print "<key>: <value>" per steward in multi-match,
		// just "<value>" in single-match (backward compatible).
		if stewardDNAAttribute != "" {
			var attrResp struct {
				Value string `json:"value"`
			}
			if err := json.Unmarshal(r.Payload, &attrResp); err != nil {
				fmt.Fprintf(os.Stderr, "error: %s: failed to parse attribute response: %v\n", key, err)
				continue
			}
			if len(matches) > 1 {
				fmt.Printf("%s: %s\n", key, attrResp.Value)
			} else {
				fmt.Println(attrResp.Value)
			}
			continue
		}

		if len(matches) > 1 {
			fmt.Printf("=== %s ===\n", key)
		}

		var apiResp struct {
			Data stewardDNAInfo `json:"data"`
		}
		if err := json.Unmarshal(r.Payload, &apiResp); err != nil {
			fmt.Fprintf(os.Stderr, "error: %s: failed to parse response: %v\n", key, err)
			continue
		}

		d := apiResp.Data
		fmt.Printf("Hostname:      %s\n", d.Hostname)
		fmt.Printf("OS:            %s\n", d.OS)
		if d.Architecture != "" {
			fmt.Printf("Architecture:  %s\n", d.Architecture)
		}
		if d.CollectedAt != "" {
			fmt.Printf("CollectedAt:   %s\n", d.CollectedAt)
		}
		for k, v := range d.Attributes {
			fmt.Printf("%s=%s\n", k, v)
		}
	}

	if overallErr != nil && len(matches) == 1 {
		for _, r := range results {
			if r.Err != nil {
				return r.Err
			}
		}
	}
	return overallErr
}

// stewardModulesCmd lists modules in use on every steward a selector matches.
var stewardModulesCmd = &cobra.Command{
	Use:   "modules <selector>",
	Short: "List modules in use on stewards matching a selector",
	Long: `Display the modules that own at least one resource on every steward the selector matches.

Derives the module list from the owning module of each DNA fragment the steward
has reported to the controller. When a steward has reported no DNA, a 501 response is returned and the
entry exits 0 with an informational message.

Examples:
  # Exact hostname (bare token, no quotes needed)
  cfg steward modules web-01

  # Exact hostname in a child tenant
  cfg steward modules acme-corp/web-01

  # Hostname glob — all hosts starting with 'db-' (must quote)
  cfg steward modules 'db-*'

  # All Linux stewards
  cfg steward modules os:linux

  # All stewards in a child tenant, JSON output
  cfg steward modules 'acme-corp/os:linux' --json

  # With explicit controller URL
  cfg steward modules web-01 --url=https://controller.example.com`,
	Args: cobra.ExactArgs(1),
	RunE: runStewardModules,
}

// stewardStatusInfo is a local representation of a steward detail from the API response.
type stewardStatusInfo struct {
	ID       string    `json:"id"`
	Status   string    `json:"status"`
	LastSeen time.Time `json:"last_seen"`
	Version  string    `json:"version"`
	// LauncherVersion and LauncherSHA256 identify the launcher supervising the steward.
	LauncherVersion string `json:"launcher_version,omitempty"`
	LauncherSHA256  string `json:"launcher_sha256,omitempty"`
	// LauncherChangeState and LauncherChangeVersion are the state and target
	// version of the steward's most recent launcher change.
	LauncherChangeState   string `json:"launcher_change_state,omitempty"`
	LauncherChangeVersion string `json:"launcher_change_version,omitempty"`
	// LauncherDeclaredVersion is the launcher version declared in the last
	// config the steward applied; LauncherPlacementState ("none", "ok" or
	// "failed") and LauncherPlacementError report whether placing it failed and
	// why.
	LauncherDeclaredVersion string            `json:"launcher_declared_version,omitempty"`
	LauncherPlacementState  string            `json:"launcher_placement_state,omitempty"`
	LauncherPlacementError  string            `json:"launcher_placement_error,omitempty"`
	ConnectionState         string            `json:"connection_state"`
	ActiveSessions          int               `json:"active_sessions"`
	TenantID                string            `json:"tenant_id,omitempty"`
	Group                   string            `json:"group,omitempty"`
	Metrics                 map[string]string `json:"metrics,omitempty"`
	ClockOffsetMs           *int64            `json:"clock_offset_ms,omitempty"`
	// KeyProtectionLevel and KeyAlgorithm describe the steward's device key
	// (ADR-034 §7). Empty protection level means the record predates the field.
	KeyProtectionLevel string `json:"key_protection_level,omitempty"`
	KeyAlgorithm       string `json:"key_algorithm,omitempty"`
	// HealthReasons is every reason the steward reports for a non-healthy status.
	HealthReasons []stewardHealthReason `json:"health_reasons,omitempty"`
	// NeverConnected is nil for a steward that has connected, and from a controller of a
	// version that does not send it.
	NeverConnected *stewardNeverConnected `json:"never_connected,omitempty"`
	DNA            *struct {
		Hostname     string `json:"hostname"`
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
	} `json:"dna,omitempty"`
	// Compliance is nil when the controller is of a version that does not send it.
	Compliance *stewardCompliance `json:"compliance,omitempty"`
}

// formatClockOffset renders a millisecond clock offset as a signed duration
// (for example "-12s", "+1.5s", "+0s").
func formatClockOffset(ms int64) string {
	d := time.Duration(ms) * time.Millisecond
	if d < 0 {
		return d.String()
	}
	return "+" + d.String()
}

// printHealthReasons prints every reason with its component, code and message.
func printHealthReasons(reasons []stewardHealthReason) {
	if len(reasons) == 0 {
		return
	}
	fmt.Printf("Health Reasons:\n")
	for _, hr := range reasons {
		fmt.Printf("  - [%s] %s", sanitizeTerminal(hr.Component), sanitizeTerminal(hr.Code))
		if hr.Message != "" {
			fmt.Printf(": %s", sanitizeTerminal(hr.Message))
		}
		fmt.Println()
	}
}

// printStewardDNA prints the host identity fields from the steward's DNA.
func printStewardDNA(dna *struct {
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
}) {
	if dna == nil {
		return
	}
	fmt.Printf("Hostname:         %s\n", sanitizeTerminal(dna.Hostname))
	fmt.Printf("OS:               %s\n", sanitizeTerminal(dna.OS))
	if dna.Architecture != "" {
		fmt.Printf("Architecture:     %s\n", sanitizeTerminal(dna.Architecture))
	}
}

// launcherDisplay renders the supervising launcher for `cfg steward status`.
func launcherDisplay(launcherVersion, sha string) string {
	switch {
	case launcherVersion != "":
		return sanitizeTerminal(launcherVersion)
	case sha != "":
		if len(sha) > 12 {
			sha = sha[:12]
		}
		return "unknown (older launcher, sha256 " + sanitizeTerminal(sha) + ")"
	default:
		return "unknown"
	}
}

// launcherChangeDisplay renders the steward's most recent launcher change for
// `cfg steward status` ("committed (v1.4.0)"), or "" when none was reported.
func launcherChangeDisplay(state, changeVersion string) string {
	if state == "" {
		return ""
	}
	out := sanitizeTerminal(strings.ReplaceAll(state, "_", " "))
	if changeVersion != "" {
		out += " (" + sanitizeTerminal(changeVersion) + ")"
	}
	return out
}

// launcherPlacementErrorDisplay renders why placing the declared launcher
// failed for `cfg steward status` ("placement of v1.4.0 failed: <reason>"), or
// "" unless the placement state is "failed".
func launcherPlacementErrorDisplay(state, declared, reason string) string {
	if state != "failed" {
		return ""
	}
	out := "placement failed"
	if declared != "" {
		out = "placement of " + sanitizeTerminal(declared) + " failed"
	}
	if reason != "" {
		out += ": " + sanitizeTerminal(reason)
	}
	return out
}

// printNeverConnected prints the lines of a steward that never connected, and nothing
// for any other steward.
func printNeverConnected(n *stewardNeverConnected) {
	if n == nil {
		return
	}
	attempt := "unknown"
	if n.LastAttemptAt != nil {
		attempt = n.LastAttemptAt.Format("2006-01-02 15:04:05")
	}
	fmt.Printf("Never connected:  %s\n", n.describe())
	fmt.Printf("Last attempt:     %s\n", attempt)
}

// statusLastSeen is the Last Seen value of the status output.
func statusLastSeen(s stewardStatusInfo) string {
	switch {
	case s.NeverConnected != nil:
		return "never"
	case s.LastSeen.IsZero():
		return ""
	default:
		return s.LastSeen.Format("2006-01-02 15:04:05")
	}
}

// printStewardStatus prints the labelled status fields of one steward.
func printStewardStatus(s stewardStatusInfo) {
	fmt.Printf("ID:               %s\n", sanitizeTerminal(s.ID))
	fmt.Printf("Status:           %s\n", sanitizeTerminal(s.Status))
	printNeverConnected(s.NeverConnected)
	fmt.Printf("Connection:       %s\n", sanitizeTerminal(s.ConnectionState))
	fmt.Printf("Last Seen:        %s\n", statusLastSeen(s))
	fmt.Printf("Version:          %s\n", sanitizeTerminal(s.Version))
	fmt.Printf("Launcher:         %s\n", launcherDisplay(s.LauncherVersion, s.LauncherSHA256))
	if change := launcherChangeDisplay(s.LauncherChangeState, s.LauncherChangeVersion); change != "" {
		fmt.Printf("Launcher change:  %s\n", change)
	}
	if s.LauncherDeclaredVersion != "" {
		fmt.Printf("Launcher target:  %s\n", sanitizeTerminal(s.LauncherDeclaredVersion))
	}
	if placement := launcherPlacementErrorDisplay(s.LauncherPlacementState, s.LauncherDeclaredVersion, s.LauncherPlacementError); placement != "" {
		fmt.Printf("Launcher error:   %s\n", placement)
	}
	if s.ClockOffsetMs != nil {
		fmt.Printf("Clock Offset:     %s\n", formatClockOffset(*s.ClockOffsetMs))
	}
	keyProtection := s.KeyProtectionLevel
	if keyProtection == "" {
		keyProtection = "unknown"
	}
	fmt.Printf("key_protection_level: %s\n", sanitizeTerminal(keyProtection))
	if s.KeyAlgorithm != "" {
		fmt.Printf("key_algorithm:        %s\n", sanitizeTerminal(s.KeyAlgorithm))
	}
	printHealthReasons(s.HealthReasons)
	printStewardDNA(s.DNA)
	if s.TenantID != "" {
		fmt.Printf("Tenant ID:        %s\n", sanitizeTerminal(s.TenantID))
	}
	if s.Group != "" {
		fmt.Printf("Group:            %s\n", sanitizeTerminal(s.Group))
	}
}

// stewardCompliance is the compliance part of the steward detail. Error is a code that
// replaces the other fields when the controller does not show the verdict.
type stewardCompliance struct {
	Status                     string              `json:"status"`
	ResourcesNotApplied        []unappliedResource `json:"resources_not_applied"`
	ResourcesNotAppliedOmitted int                 `json:"resources_not_applied_omitted"`
	Error                      string              `json:"error"`
}

// unappliedResource is one resource the steward's last run did not apply.
type unappliedResource struct {
	Resource string `json:"resource"`
	Module   string `json:"module"`
	Reason   string `json:"reason"`
}

func fetchStewardDetail(ctx context.Context, client *APIClient, id string) (json.RawMessage, error) {
	resp, err := client.Get(ctx, "/api/v1/stewards/"+id)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch steward: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "failed to close response body: %v\n", err)
		}
	}()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("steward %s not found", id)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API request failed: %s - %s", resp.Status, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}
	return body, nil
}

// String is the text of the Compliance line. A controller of an earlier version sends no
// compliance part.
func (c *stewardCompliance) String() string {
	switch {
	case c == nil:
		return "not reported (this controller version does not send it)"
	case c.Error == "not_permitted":
		return "not permitted (needs steward:read-compliance)"
	case c.Error == "assurance_required":
		return "not shown (steward:read-compliance asks for more than this sign-in)"
	case c.Error == "unavailable":
		return "unavailable (the controller could not determine it)"
	case c.Error != "":
		return "unavailable (" + sanitizeTerminal(c.Error) + ")"
	case c.Status == "":
		return "unavailable (the controller sent no status)"
	}
	return sanitizeTerminal(c.Status)
}

func printStewardCompliance(c *stewardCompliance) {
	fmt.Printf("Compliance:       %s\n", c)
	if c != nil && c.Error == "" {
		printUnappliedResources(c.ResourcesNotApplied, c.ResourcesNotAppliedOmitted)
	}
}

// String is one line of the list. An entry without a resource is a required module,
// and one without a module as well is the run itself.
func (r unappliedResource) String() string {
	resource, module, reason := sanitizeTerminal(r.Resource), sanitizeTerminal(r.Module), sanitizeTerminal(r.Reason)
	name := fmt.Sprintf("%s [%s]", resource, module)
	switch {
	case resource == "" && module == "":
		return reason
	case resource == "":
		name = "module " + module
	}
	if reason == "" {
		return name
	}
	return name + ": " + reason
}

func printUnappliedResources(resources []unappliedResource, omitted int) {
	if len(resources) == 0 {
		if omitted > 0 {
			fmt.Printf("Resources not applied: %d (not shown)\n", omitted)
		}
		return
	}
	fmt.Println("Resources not applied:")
	for _, r := range resources {
		fmt.Printf("  - %s\n", r)
	}
	if omitted > 0 {
		fmt.Printf("  (%d more not shown)\n", omitted)
	}
}

func runStewardStatus(_ *cobra.Command, args []string) error {
	selector := args[0]

	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	matches, err := resolveOrFailFast(context.Background(), client, selector)
	if err != nil {
		return err
	}

	results, overallErr := fanOutConcurrent(context.Background(), matches,
		func(ctx context.Context, s StewardInfo) (json.RawMessage, error) {
			return fetchStewardDetail(ctx, client, s.ID)
		})

	if stewardStatusJSONOutput {
		if err := writeTerminalSafeJSON(os.Stdout, keyedOutput(matches, results)); err != nil {
			return err
		}
		return overallErr
	}

	printStewardStatusResults(matches, results)

	if overallErr != nil && len(matches) == 1 {
		for _, r := range results {
			if r.Err != nil {
				return r.Err
			}
		}
	}
	return overallErr
}

// printStewardStatusResults prints the status of each steward that was read, and the
// error of each that was not when there is more than one.
func printStewardStatusResults(matches []StewardInfo, results map[string]fanOutResult) {
	for _, m := range matches {
		key := stewardKey(m)
		r := results[key]
		// The key holds the hostname, which the steward reports.
		name := sanitizeTerminal(key)
		if r.Err != nil {
			if len(matches) > 1 {
				fmt.Fprintf(os.Stderr, "error: %s: %v\n", name, r.Err)
			}
			continue
		}

		if len(matches) > 1 {
			fmt.Printf("=== %s ===\n", name)
		}

		var apiResp struct {
			Data stewardStatusInfo `json:"data"`
		}
		if err := json.Unmarshal(r.Payload, &apiResp); err != nil {
			fmt.Fprintf(os.Stderr, "error: %s: failed to parse result: %v\n", name, err)
			continue
		}

		printStewardStatus(apiResp.Data)
		printStewardCompliance(apiResp.Data.Compliance)
	}
}

// modulesNotImplementedPayload is the sentinel returned by the fan-out action
// when a steward reports 501 (module list not yet available). Mirrors the
// logsNotImplementedPayload pattern so the output phase can distinguish
// "not implemented" from a genuine read failure without forcing a non-zero exit.
var modulesNotImplementedPayload = json.RawMessage(`{"status":"not_implemented"}`)

func runStewardModules(_ *cobra.Command, args []string) error {
	selector := args[0]

	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	matches, err := resolveOrFailFast(context.Background(), client, selector)
	if err != nil {
		return err
	}

	results, overallErr := fanOutConcurrent(context.Background(), matches,
		func(ctx context.Context, s StewardInfo) (json.RawMessage, error) {
			resp, err := client.Get(ctx, "/api/v1/stewards/"+s.ID+"/modules")
			if err != nil {
				return nil, fmt.Errorf("failed to fetch steward modules: %w", err)
			}
			defer func() {
				if err := resp.Body.Close(); err != nil {
					fmt.Fprintf(os.Stderr, "failed to close response body: %v\n", err)
				}
			}()

			if resp.StatusCode == http.StatusNotFound {
				return nil, fmt.Errorf("steward %s not found", s.ID)
			}
			if resp.StatusCode == http.StatusNotImplemented {
				return modulesNotImplementedPayload, nil
			}
			if resp.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(resp.Body)
				return nil, fmt.Errorf("API request failed: %s - %s", resp.Status, string(body))
			}

			body, err := io.ReadAll(resp.Body)
			if err != nil {
				return nil, fmt.Errorf("failed to read response: %w", err)
			}
			return body, nil
		})

	if stewardModulesJSON {
		entries := keyedOutput(matches, results)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(entries); err != nil {
			return err
		}
		return overallErr
	}

	for _, m := range matches {
		key := stewardKey(m)
		r := results[key]
		if r.Err != nil {
			if len(matches) > 1 {
				fmt.Fprintf(os.Stderr, "error: %s: %v\n", key, r.Err)
			}
			continue
		}

		if len(matches) > 1 {
			fmt.Printf("=== %s ===\n", key)
		}

		var statusCheck struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(r.Payload, &statusCheck) == nil && statusCheck.Status == "not_implemented" {
			fmt.Println("Module list not available for this steward. The steward has not reported DNA yet.")
			continue
		}

		var apiResp struct {
			Data struct {
				Modules []struct {
					Name    string `json:"name"`
					Version string `json:"version,omitempty"`
				} `json:"modules"`
			} `json:"data"`
		}
		if err := json.Unmarshal(r.Payload, &apiResp); err != nil {
			fmt.Fprintf(os.Stderr, "error: %s: failed to parse response: %v\n", key, err)
			continue
		}

		if len(apiResp.Data.Modules) == 0 {
			fmt.Println("No modules own resources on this steward.")
			continue
		}

		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		if _, err := fmt.Fprintln(w, "NAME\tVERSION"); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w, "----\t-------"); err != nil {
			return err
		}
		for _, mod := range apiResp.Data.Modules {
			if _, err := fmt.Fprintf(w, "%s\t%s\n", mod.Name, mod.Version); err != nil {
				return err
			}
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}

	if overallErr != nil && len(matches) == 1 {
		for _, r := range results {
			if r.Err != nil {
				return r.Err
			}
		}
	}
	return overallErr
}

// stewardRow is one line of the steward list table.
type stewardRow struct {
	ID, Status, Version, Hostname string
	LastSeen                      time.Time
	HealthReasons                 []stewardHealthReason
	TamperCodes                   []string
	NeverConnected                *stewardNeverConnected
	DNAUnreadable                 bool
}

func rowsFromStewardInfos(in []StewardInfo) []stewardRow {
	rows := make([]stewardRow, len(in))
	for i, s := range in {
		rows[i] = stewardRow{ID: s.ID, Status: s.Status, Version: s.Version, LastSeen: s.LastSeen, HealthReasons: s.HealthReasons, TamperCodes: s.TamperCodes, NeverConnected: s.NeverConnected, DNAUnreadable: s.DNAUnreadable}
		if s.DNA != nil {
			rows[i].Hostname = s.DNA.Hostname
		}
	}
	return rows
}

func rowsFromStewardEntries(in []stewardEntry) []stewardRow {
	rows := make([]stewardRow, len(in))
	for i, s := range in {
		rows[i] = stewardRow{ID: s.ID, Status: s.Status, Version: s.Version, LastSeen: s.LastSeen, HealthReasons: s.HealthReasons, TamperCodes: s.TamperCodes, NeverConnected: s.NeverConnected, DNAUnreadable: s.DNAUnreadable}
		if s.DNA != nil {
			rows[i].Hostname = s.DNA.Hostname
		}
	}
	return rows
}

// tamperedStatus is the steward status a tamper alarm sets.
const tamperedStatus = "tampered"

// sortTamperedFirst moves tampered stewards to the top, keeping the relative order
// of every other row, so the highest-severity rows are read first.
func sortTamperedFirst(rows []stewardRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		return rows[i].Status == tamperedStatus && rows[j].Status != tamperedStatus
	})
}

// reasonsForRow returns the reasons the REASONS column shows. A tampered steward
// whose live reasons were replaced by a healthy heartbeat still shows the codes of
// its last alarm.
func reasonsForRow(s stewardRow) []stewardHealthReason {
	if len(s.HealthReasons) > 0 || s.Status != tamperedStatus {
		return s.HealthReasons
	}
	out := make([]stewardHealthReason, len(s.TamperCodes))
	for i, c := range s.TamperCodes {
		out[i] = stewardHealthReason{Code: c}
	}
	return out
}

// listStatusCells returns the STATUS and LAST SEEN cells of one list row.
func listStatusCells(s stewardRow) (status, lastSeen string) {
	status = sanitizeTerminal(s.Status)
	if s.NeverConnected != nil {
		return status + " (never connected)", "never, " + s.NeverConnected.describe()
	}
	if !s.LastSeen.IsZero() {
		lastSeen = s.LastSeen.Format("2006-01-02 15:04:05")
	}
	return status, lastSeen
}

// printStewardTable writes the `cfg steward list` table for the given stewards.
func printStewardTable(stewards []stewardRow) error {
	sortTamperedFirst(stewards)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(w, "ID\tSTATUS\tREASONS\tVERSION\tLAST SEEN\tHOSTNAME"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "--\t------\t-------\t-------\t---------\t--------"); err != nil {
		return err
	}
	for _, s := range stewards {
		status, lastSeen := listStatusCells(s)
		hostname := sanitizeTerminal(s.Hostname)
		if s.DNAUnreadable {
			hostname = "(DNA unreadable)"
		}
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", sanitizeTerminal(s.ID), status, formatReasonsColumn(reasonsForRow(s)),
			sanitizeTerminal(s.Version), lastSeen, hostname); err != nil {
			return err
		}
	}
	return w.Flush()
}

func runStewardList(cmd *cobra.Command, args []string) error {
	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	// Selector path: resolve matching stewards via POST /api/v1/fleet/resolve.
	if len(args) > 0 {
		matches, err := resolveOrFailFast(context.Background(), client, args[0])
		if err != nil {
			return err
		}
		return printStewardTable(rowsFromStewardInfos(matches))
	}

	// No-arg path: unchanged GET /api/v1/stewards behavior (backward compatible).
	resp, err := client.Get(context.Background(), "/api/v1/stewards")
	if err != nil {
		return fmt.Errorf("failed to fetch stewards: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			fmt.Printf("Failed to close response body: %v\n", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("API request failed: %s - %s", resp.Status, string(body))
	}

	var apiResp struct {
		Data []stewardEntry `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&apiResp); err != nil {
		return fmt.Errorf("failed to parse response: %w", err)
	}

	if len(apiResp.Data) == 0 {
		fmt.Println("No stewards registered.")
		printPendingRegistrationCount(client)
		return nil
	}

	if err := printStewardTable(rowsFromStewardEntries(apiResp.Data)); err != nil {
		return err
	}

	printPendingRegistrationCount(client)
	return nil
}

// printPendingRegistrationCount appends a trailing pending-count line to the
// default `cfg steward list` output so a queued steward is distinguishable from
// one that never contacted the controller (Issue #3786). Best-effort: a caller
// without the registration:list-pending permission gets a 403 here, which is
// silently omitted rather than failing the whole command. A zero count is also
// omitted — the line exists to surface a backlog, not to announce its absence.
func printPendingRegistrationCount(client *APIClient) {
	pending, status, err := client.ListPendingRegistrationsWithHTTPStatus(context.Background())
	if err != nil || status != http.StatusOK || len(pending) == 0 {
		return
	}
	fmt.Printf("\n%d pending registration(s) — cfg registration pending\n", len(pending))
}

// ---------------------------------------------------------------------------
// Run subcommand types
// ---------------------------------------------------------------------------

// commandSignature holds the cryptographic signature embedded in run-command requests.
type commandSignature struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`      // base64-encoded raw signature bytes
	PublicKey string `json:"public_key"` // cert PEM from the payload-signing credential
}

// runRecord mirrors the fields returned by GET /api/v1/runs/{run_id}.
type runRecord struct {
	RunID         string `json:"run_id"`
	Status        string `json:"status"`
	JobCount      int    `json:"job_count"`
	CompletedJobs int    `json:"completed_jobs"`
	FailedJobs    int    `json:"failed_jobs"`

	ScriptVersion string `json:"script_version"`
	ScriptHash    string `json:"script_hash"`

	// WorkflowExecutionID and WorkflowName name the workflow execution whose script
	// step started the run; both are empty on every other run.
	WorkflowExecutionID string `json:"workflow_execution_id"`
	WorkflowName        string `json:"workflow_name"`

	// SignatureKind ("passkey" or "certificate") and SignedBy name the kind and
	// the account of a person's signature over the run; both are empty on every
	// other run.
	SignatureKind string `json:"signature_kind"`
	SignedBy      string `json:"signed_by"`
	// SignedByName is the username of that account; empty when the controller did not
	// send it (the caller may not read the account, or it no longer exists).
	SignedByName string `json:"signed_by_name"`
}

// runSignedLine is the line run-status and run-result print for a run a person
// signed: "Signed by <username> (<account id>) with a passkey" or "... with a
// certificate", with the account ID alone when the controller sent no name. A
// kind this CLI does not know is printed quoted. It is empty for every other run.
func runSignedLine(run *runRecord) string {
	if run.SignatureKind == "" || run.SignedBy == "" {
		return ""
	}
	var with string
	switch run.SignatureKind {
	case "passkey":
		with = "a passkey"
	case "certificate":
		with = "a certificate"
	default:
		with = fmt.Sprintf("a signature of kind %q", run.SignatureKind)
	}
	signer := escapeControl(run.SignedBy)
	if run.SignedByName != "" {
		signer = fmt.Sprintf("%s (%s)", escapeControl(run.SignedByName), signer)
	}
	return fmt.Sprintf("Signed by %s with %s", signer, with)
}

// runJobRecord mirrors the fields returned by GET /api/v1/runs/{run_id}/jobs.
type runJobRecord struct {
	JobID       string `json:"job_id"`
	RunID       string `json:"run_id"`
	DeviceID    string `json:"device_id"`
	ExecutionID string `json:"execution_id,omitempty"`
	Status      string `json:"status"`
	Output      string `json:"output,omitempty"`
	ExitCode    int    `json:"exit_code,omitempty"`
	ResultCode  string `json:"result_code,omitempty"`
	// ResultDetail is the controller's text for an outcome it assigned itself
	// (for example "expired, not run"). It is shown in place of the CLI's words
	// for ResultCode.
	ResultDetail string `json:"result_detail,omitempty"`
	// Stderr is the job's standard error, as the steward reported it.
	Stderr string `json:"stderr,omitempty"`
	// Note is what the controller says about how the script ran (for example
	// that it ran without cfg API access on a locked steward).
	Note string `json:"note,omitempty"`

	ScriptVersion string `json:"script_version"`
	ScriptHash    string `json:"script_hash"`
}

// ---------------------------------------------------------------------------
// run-script
// ---------------------------------------------------------------------------

// runScriptInputs validates the flags that must hold before any request is made:
// the script and its exact version are required and must pass checkScriptRef, the
// targets are required, --skip-offline is refused, then the --param values are parsed.
func runScriptInputs() (map[string]string, error) {
	if strings.TrimSpace(stewardRunVersion) == "" {
		return nil, fmt.Errorf("--version is required: name the exact script version to run")
	}
	if strings.TrimSpace(stewardRunScript) == "" {
		return nil, fmt.Errorf("--script is required: name the library script to run")
	}
	if err := checkScriptRef("--script", stewardRunScript, "--version", stewardRunVersion); err != nil {
		return nil, err
	}
	if stewardRunSkipOffline {
		return nil, fmt.Errorf("--skip-offline is not available for a library script: the run queues a job for every matched steward, offline ones included; narrow --target instead")
	}
	if err := checkRunScriptTargets(stewardRunTarget); err != nil {
		return nil, err
	}
	return parseRunParams(stewardRunParams)
}

// runRunScript runs a library script version now through its published one-step
// workflow: it reads the workflow's state (and says what to do when it is not
// published), confirms the targets, executes the workflow at the exact version with
// the targets and parameters as run inputs, and waits, bounded, for the execution to
// name its run. The run is then read like any other run (run-status, run-result,
// run-cancel).
func runRunScript(_ *cobra.Command, _ []string) error {
	params, err := runScriptInputs()
	if err != nil {
		return err
	}
	if err := checkPasskeyFlags(stewardRunPasskey); err != nil {
		return err
	}

	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	st, err := callScriptRunWorkflow(client, stewardRunScript, stewardRunVersion, stewardRunTenant, stewardRunOrigin)
	if err != nil {
		return err
	}
	if st.State != runWorkflowStatePublished {
		return runWorkflowNotRunnable(st, stewardRunScript, stewardRunVersion, stewardRunTenant)
	}

	matches, err := resolveRunScriptTargets(client, st.RunTenant)
	if err != nil {
		return err
	}

	ctx := context.Background()
	var targetIDs []string // nil when the stewards could not be listed (steward:list)
	for _, m := range matches {
		targetIDs = append(targetIDs, m.ID)
	}
	signature, err := signLibraryRun(ctx, client, librarySignRequest{
		Selector:   stewardRunTarget, // the targets input of the execute; ?tenant= names the run tenant
		LibraryRun: libraryRunName{ScriptID: stewardRunScript, Version: stewardRunVersion, Parameters: params},
	}, runScriptQuery(stewardRunTenant, stewardRunOrigin), targetIDs, stewardRunPasskey)
	if err != nil {
		return err
	}
	execID, err := startScriptRunWorkflow(ctx, client, st, stewardRunTenant, stewardRunOrigin, stewardRunTarget, params, signature)
	if err != nil {
		return err
	}
	runID, err := awaitScriptRunID(ctx, client, st.WorkflowID, execID, stewardRunTenant)
	return reportRunScript(ctx, client, matches, execID, runID, err)
}

// reportRunScript prints the outcome of a run now: the run ID (or the JSON), with --wait the
// results of the run once it ended, or the error that kept the run ID from being learned.
func reportRunScript(ctx context.Context, client *APIClient, matches []StewardInfo, execID, runID string, awaitErr error) error {
	if _, unfollowable := runStartedUnfollowable(awaitErr); unfollowable {
		return reportRunStartedUnfollowed(matches, execID)
	}
	if awaitErr != nil {
		return awaitErr
	}

	if stewardRunWait {
		return waitAndReportRunScript(ctx, client, matches, execID, runID)
	}

	if stewardRunScriptJSONOutput {
		return emitRunScriptJSON(matches, stewardRunTarget, runID, execID)
	}

	fmt.Println(runID)
	return nil
}

// reportRunStartedUnfollowed answers a run now that started but whose execution the caller may
// not read (workflow:execute without workflow:read), so its run ID is unknown. The run ID is
// learned only from that execution read, so following the run needs workflow:read. The run is
// not a failure: it prints the execution ID and exits 0, with --json an empty run_id. --wait
// needs the run ID, so it returns an error that says the run started and what following it needs.
func reportRunStartedUnfollowed(matches []StewardInfo, execID string) error {
	if stewardRunWait {
		return fmt.Errorf("the run started as execution %s and cannot be waited for: following it needs workflow:read", escapeControl(execID))
	}
	if stewardRunScriptJSONOutput {
		return emitRunScriptJSON(matches, stewardRunTarget, "", execID)
	}
	fmt.Printf("The run started. Execution ID: %s\nFollowing it needs workflow:read; your permissions do not read the execution, so the run ID is not shown.\n", escapeControl(execID))
	return nil
}

// ---------------------------------------------------------------------------
// run-command
// ---------------------------------------------------------------------------

func runRunCommand(_ *cobra.Command, args []string) error {
	content, err := readCommandContent(args[0])
	if err != nil {
		return err
	}

	params, err := parseRunParams(stewardRunParams)
	if err != nil {
		return err
	}

	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	var matches []StewardInfo
	if stewardRunTarget != "" {
		matches, err = resolveActionTargets(context.Background(), client, stewardRunTarget)
		if err != nil {
			return err
		}
		if err := confirmMultiHost(matches, stewardYes); err != nil {
			return err
		}
	}

	// The operator signature binds an explicit, resolved target-ID list (Issue #3694).
	// An empty --target means "all stewards" server-side, so resolve "all" here too;
	// otherwise reuse the resolution already done above for the confirm gate.
	envelopeMatches := matches
	if stewardRunTarget == "" {
		envelopeMatches, err = resolveActionTargets(context.Background(), client, "all")
		if err != nil {
			return err
		}
	}
	sig, envelope, err := buildAndSignEnvelope(content, stewardRunShell, stewardIDs(envelopeMatches))
	if err != nil {
		return err
	}

	reqBody := map[string]interface{}{
		"target":       stewardRunTarget,
		"content":      base64.StdEncoding.EncodeToString(content),
		"shell":        stewardRunShell,
		"params":       params,
		"skip_offline": stewardRunSkipOffline,
		"signature":    sig,
		"targets":      envelope.Targets,
		"nonce":        envelope.Nonce,
		"expires_at":   envelope.ExpiresAt.Format(time.RFC3339),
	}

	bodyJSON, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("failed to encode request: %w", err)
	}

	submitted, err := submitRunCommand(client, bodyJSON, "run")
	if err != nil {
		return err
	}
	runID := submitted.RunID
	skipped := reportSkippedOffline(envelopeMatches, submitted.SkippedOffline)

	if stewardRunCommandJSONOutput && len(matches) > 0 {
		return emitKeyedDispatchOutputExcept(matches, map[string]interface{}{"run_id": runID}, skipped)
	}

	if stewardRunWait {
		fmt.Printf("Run ID: %s\n", runID)
		return waitForRunOutcome(context.Background(), client, runID, stewardRunWaitTimeout, os.Stdout)
	}

	fmt.Println(runID)
	return nil
}

// stewardIDs returns the ID of each steward, in order: the target list an operator
// envelope is signed for.
func stewardIDs(stewards []StewardInfo) []string {
	ids := make([]string, len(stewards))
	for i, m := range stewards {
		ids[i] = m.ID
	}
	return ids
}

// errSkippedOffline is the --json error of a steward that --skip-offline left out.
var errSkippedOffline = errors.New("skipped: the steward is offline; nothing was queued for it")

// reportSkippedOffline prints one stderr line per steward the controller left out of the
// run as offline, and returns those stewards by ID with the error their --json entry
// carries. A skipped ID that is not in matches is printed as the ID alone.
func reportSkippedOffline(matches []StewardInfo, skippedIDs []string) map[string]error {
	keys := make(map[string]string, len(matches))
	for _, m := range matches {
		keys[m.ID] = stewardKey(m)
	}
	skipped := make(map[string]error, len(skippedIDs))
	for _, id := range skippedIDs {
		key, ok := keys[id]
		if !ok {
			key = id
		}
		fmt.Fprintf(os.Stderr, "skipped %s: offline, nothing was queued for it\n", escapeControl(key))
		skipped[id] = errSkippedOffline
	}
	return skipped
}

// submittedRunCommand is the controller's answer to an accepted inline command.
// SkippedOffline holds the matched stewards it left out because the request set
// skip_offline.
type submittedRunCommand struct {
	RunID          string   `json:"run_id"`
	SkippedOffline []string `json:"skipped_offline"`
}

// submitRunCommand POSTs a signed inline-command body to /api/v1/runs/command and
// returns the controller's answer. what names the submission in the transport error
// ("run" for run-command, "command" for exec).
func submitRunCommand(client *APIClient, bodyJSON []byte, what string) (submittedRunCommand, error) {
	resp, err := client.doRequest(context.Background(), http.MethodPost, "/api/v1/runs/command", bytes.NewReader(bodyJSON))
	if err != nil {
		return submittedRunCommand{}, fmt.Errorf("failed to submit %s: %w", what, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		return submittedRunCommand{}, fmt.Errorf("API request failed: %s - %s", resp.Status, string(body))
	}

	var apiResp struct {
		Data submittedRunCommand `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&apiResp); err != nil {
		return submittedRunCommand{}, fmt.Errorf("failed to parse response: %w", err)
	}
	return apiResp.Data, nil
}

// ---------------------------------------------------------------------------
// exec (selector-based ad-hoc run)
// ---------------------------------------------------------------------------

// execCLIOutputCap is the maximum bytes of job output the CLI displays.
// If the output exceeds this cap, a truncation warning is printed to stderr.
const execCLIOutputCap = 64 * 1024

// buildExecRequestJSON returns the POST /api/v1/runs/command body for `steward exec`:
// signed by the passkey sign ceremony with --passkey, by the X.509 signing credential
// otherwise.
func buildExecRequestJSON(ctx context.Context, client *APIClient, selector string, content []byte, targetIDs []string, execTimeout time.Duration) ([]byte, error) {
	var reqBody map[string]interface{}
	var err error
	if stewardExecPasskey {
		reqBody, err = passkeyExecRequestBody(ctx, client, selector, content, stewardExecShell, targetIDs)
	} else {
		reqBody, err = x509ExecRequestBody(selector, content, stewardExecShell, targetIDs)
	}
	if err != nil {
		return nil, err
	}
	// Not part of the signed envelope; the steward clamps it to 60m.
	reqBody["timeout_seconds"] = int((execTimeout + time.Second - 1) / time.Second)

	bodyJSON, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("failed to encode request: %w", err)
	}
	return bodyJSON, nil
}

// x509ExecRequestBody signs the envelope with the X.509 signing credential and returns
// the request body that carries the signature.
func x509ExecRequestBody(selector string, content []byte, shell string, targetIDs []string) (map[string]interface{}, error) {
	sig, envelope, err := buildAndSignEnvelope(content, shell, targetIDs)
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"target":     selector,
		"content":    base64.StdEncoding.EncodeToString(content),
		"shell":      shell,
		"signature":  sig,
		"targets":    envelope.Targets,
		"nonce":      envelope.Nonce,
		"expires_at": envelope.ExpiresAt.Format(time.RFC3339),
	}, nil
}

// effectiveExecTimeout is --timeout, or the default when it is not positive.
func effectiveExecTimeout() time.Duration {
	if stewardExecTimeout <= 0 {
		return defaultStewardExecTimeout
	}
	return stewardExecTimeout
}

func runRunCommandSingle(_ *cobra.Command, args []string) error {
	selector := args[0]

	if stewardExecCommand == "" {
		return fmt.Errorf("--command is required")
	}
	if stewardExecShell == "" {
		return fmt.Errorf("--shell is required")
	}
	if err := checkPasskeyExecFlags(); err != nil {
		return err
	}

	content, err := readCommandContent(stewardExecCommand)
	if err != nil {
		return err
	}

	execTimeout := effectiveExecTimeout()
	// The CLI waits for the steward to finish, so its wait covers the execution
	// timeout plus the time to dispatch and report.
	waitTimeout := execTimeout + stewardExecDispatchMargin

	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	// Resolve selector to determine match count for the confirm gate.
	// exec is a mutating verb (A4): confirmMultiHost blocks when N > 1 and
	// --yes is absent.
	matches, err := resolveActionTargets(context.Background(), client, selector)
	if err != nil {
		return err
	}
	if err := confirmMultiHost(matches, stewardYes); err != nil {
		return err
	}

	// The operator signature binds the explicit, already-resolved target-ID list
	// (Issue #3694) — reusing `matches` from the confirm-gate resolution above.
	bodyJSON, err := buildExecRequestJSON(context.Background(), client, selector, content, stewardIDs(matches), execTimeout)
	if err != nil {
		return err
	}

	submitted, err := submitRunCommand(client, bodyJSON, "command")
	if err != nil {
		return err
	}
	runID := submitted.RunID
	// In --json mode, route progress text to stderr so stdout carries only
	// the keyed JSON payload.
	progressW := io.Writer(os.Stdout)
	if stewardExecJSONOutput {
		progressW = os.Stderr
	}
	if _, err := fmt.Fprintf(progressW, "Run ID: %s\n", runID); err != nil {
		return fmt.Errorf("failed to write progress: %w", err)
	}

	run, err := waitForRunRecord(context.Background(), client, runID, waitTimeout, progressW)
	if err != nil {
		return err
	}
	if err := fetchAndDisplayExecOutput(client, runID, matches); err != nil {
		return err
	}
	if run.Status != "completed" {
		return runEndedError(runID, run)
	}
	return nil
}

// fetchAndDisplayExecOutput retrieves job records for runID and prints output
// for every steward in matches. Each steward gets a host-prefixed block in
// human mode; --json produces a keyed-by-steward array (story 4 schema).
// Applies the 64 KB CLI display cap per steward in human mode. Everything is
// printed first; then it returns execJobsError when any matched steward has no
// job record or a job that did not complete.
func fetchAndDisplayExecOutput(client *APIClient, runID string, matches []StewardInfo) error {
	resp, err := client.Get(context.Background(), "/api/v1/runs/"+runID+"/jobs")
	if err != nil {
		return fmt.Errorf("failed to fetch job output: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("failed to get job results: %s - %s", resp.Status, string(body))
	}

	var apiResp struct {
		Data []runJobRecord `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&apiResp); err != nil {
		return fmt.Errorf("failed to parse job results: %w", err)
	}

	// Index returned jobs by device ID for O(1) lookup when building per-steward output.
	jobByDevice := make(map[string]runJobRecord, len(apiResp.Data))
	for _, job := range apiResp.Data {
		jobByDevice[job.DeviceID] = job
	}

	if stewardExecJSONOutput {
		if err := printExecJSON(matches, jobByDevice); err != nil {
			return err
		}
	} else {
		printExecBlocks(matches, jobByDevice)
	}
	return execJobsError(matches, jobByDevice)
}

// printExecJSON writes exec's --json output: one keyed entry per matched steward.
func printExecJSON(matches []StewardInfo, jobByDevice map[string]runJobRecord) error {
	perStewardResult := make(map[string]fanOutResult, len(matches))
	for _, m := range matches {
		key := stewardKey(m)
		job, ok := jobByDevice[m.ID]
		if !ok {
			perStewardResult[key] = fanOutResult{
				Err: fmt.Errorf("no job record returned for steward %s", m.ID),
			}
			continue
		}
		payload, merr := json.Marshal(execJobPayload(job))
		if merr != nil {
			return fmt.Errorf("failed to marshal job output: %w", merr)
		}
		perStewardResult[key] = fanOutResult{
			Success: job.Status == "completed",
			Payload: payload,
		}
	}
	entries := keyedOutput(matches, perStewardResult)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(entries)
}

// printExecBlocks prints one host-prefixed block per matched steward, in match
// order; a steward with no job record gets a warning on stderr.
func printExecBlocks(matches []StewardInfo, jobByDevice map[string]runJobRecord) {
	for _, m := range matches {
		key := stewardKey(m)
		job, ok := jobByDevice[m.ID]
		if !ok {
			fmt.Fprintf(os.Stderr, "warning: no job record returned for %s\n", key)
			continue
		}
		printExecJob(key, job)
	}
}

// execJobsError names the matched stewards whose job did not complete (no job
// record, or a job status other than completed); nil when every one completed.
func execJobsError(matches []StewardInfo, jobByDevice map[string]runJobRecord) error {
	var notCompleted []string
	for _, m := range matches {
		if job, ok := jobByDevice[m.ID]; !ok || job.Status != "completed" {
			notCompleted = append(notCompleted, escapeControl(stewardKey(m)))
		}
	}
	if len(notCompleted) == 0 {
		return nil
	}
	return fmt.Errorf("the command did not complete on %d of %d stewards: %s",
		len(notCompleted), len(matches), strings.Join(notCompleted, ", "))
}

// execJobPayload is one steward's --json result of exec. Every payload carries
// the job's stderr, result_code and result_detail (empty when the job has none).
// A result_code marks an outcome the controller assigned itself, with its
// result_detail when it words that code. It does not mean that the command did not
// run: a "no_result" job may have run, and for an "expired" one the controller only
// has no record of a send.
// A job with a note carries it as note. Strings are passed as the controller sent
// them, neither altered nor truncated.
func execJobPayload(job runJobRecord) map[string]interface{} {
	payload := map[string]interface{}{
		"exit_code":     job.ExitCode,
		"output":        job.Output,
		"stderr":        job.Stderr,
		"status":        job.Status,
		"result_code":   job.ResultCode,
		"result_detail": job.ResultDetail,
	}
	if job.Note != "" {
		payload["note"] = job.Note
	}
	return payload
}

// printExecJob prints one steward's host-prefixed block of exec on stdout and
// its stderr, under its own header, on cfg's stderr. Output and stderr are each
// capped at execCLIOutputCap.
func printExecJob(key string, job runJobRecord) {
	output := capExecText(key, "output", job.Output)
	fmt.Printf("=== %s ===\n", key)
	fmt.Println(execJobResultLine(job))
	if output != "" {
		fmt.Print(output)
	}
	printExecStderr(key, job)
}

// execJobResultLine is the line under a steward's header. A job the controller
// ended itself prints its result as run-result does (jobResultCell) in place of
// an exit code it never had, and a job cancelled without a result code says
// so; any other job prints its exit code, followed by its note when it has one.
func execJobResultLine(job runJobRecord) string {
	switch {
	case job.ResultCode != "" || job.ResultDetail != "":
		return "Result: " + jobResultCell(job)
	case job.Status == "cancelled":
		return "Result: cancelled"
	case job.Note != "":
		return fmt.Sprintf("Exit code: %d (%s)", job.ExitCode, sanitizeTerminal(job.Note))
	default:
		return fmt.Sprintf("Exit code: %d", job.ExitCode)
	}
}

// printExecStderr writes a job's stderr to cfg's stderr under a
// "=== <key> stderr ===" header, capped and with control characters other than
// newline, carriage return and tab, and bidirectional controls, replaced by '?'. A
// stderr that is the result_detail already shown on the Result line is not printed again.
func printExecStderr(key string, job runJobRecord) {
	if job.Stderr == "" || job.Stderr == job.ResultDetail {
		return
	}
	stderr := capExecText(key, "stderr", job.Stderr)
	fmt.Fprintf(os.Stderr, "=== %s stderr ===\n%s", escapeControl(key), maskTerminalControls(stderr, "\r"))
	if !strings.HasSuffix(stderr, "\n") {
		fmt.Fprintln(os.Stderr)
	}
}

// capExecText cuts text to execCLIOutputCap, with a warning on stderr that
// names the steward and the stream when it does.
func capExecText(key, stream, text string) string {
	if len(text) <= execCLIOutputCap {
		return text
	}
	fmt.Fprintf(os.Stderr, "warning: %s for %s truncated at 64 KB\n", stream, escapeControl(key))
	return cutText(text, execCLIOutputCap)
}

// ---------------------------------------------------------------------------
// run-status
// ---------------------------------------------------------------------------

func runRunStatus(_ *cobra.Command, args []string) error {
	runID := args[0]

	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	run, err := fetchRunRecord(context.Background(), client, runID)
	if err != nil {
		return err
	}

	fmt.Printf("Run ID:    %s\n", run.RunID)
	fmt.Printf("Status:    %s\n", run.Status)
	fmt.Printf("Jobs:      %d total, %d completed, %d failed\n", run.JobCount, run.CompletedJobs, run.FailedJobs)
	if run.ScriptVersion != "" {
		fmt.Printf("Version:   %s\n", run.ScriptVersion)
		fmt.Printf("Hash:      %s\n", run.ScriptHash)
	}
	if run.WorkflowExecutionID != "" {
		fmt.Printf("Workflow:  %s (execution %s)\n", escapeControl(run.WorkflowName), escapeControl(run.WorkflowExecutionID))
	}
	if line := runSignedLine(run); line != "" {
		fmt.Println(line)
	}
	return nil
}

// ---------------------------------------------------------------------------
// run-result
// ---------------------------------------------------------------------------

func runRunResult(_ *cobra.Command, args []string) error {
	runID := args[0]

	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	ctx := context.Background()
	run, err := fetchRunRecord(ctx, client, runID)
	if err != nil {
		return err
	}
	jobs, err := fetchRunJobs(ctx, client, runID)
	if err != nil {
		return err
	}
	jobs = filterJobsByDevice(jobs, stewardRunResultDevice)
	if stewardRunResultDevice != "" && len(jobs) == 0 {
		return fmt.Errorf("run %s has no job for device %q", runID, stewardRunResultDevice)
	}

	if reportJSONOutput() {
		return printRunResultJSON(os.Stdout, runID, run, jobs)
	}
	return printRunReport(os.Stdout, runID, run, jobs, nil)
}

func fetchRunJobs(ctx context.Context, client *APIClient, runID string) ([]runJobRecord, error) {
	resp, err := client.Get(ctx, "/api/v1/runs/"+runID+"/jobs")
	if err != nil {
		return nil, fmt.Errorf("failed to fetch run jobs: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("run %s not found", runID)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API request failed: %s - %s", resp.Status, string(body))
	}

	var apiResp struct {
		Data []runJobRecord `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&apiResp); err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}
	return apiResp.Data, nil
}

func filterJobsByDevice(jobs []runJobRecord, device string) []runJobRecord {
	if device == "" {
		return jobs
	}
	filtered := jobs[:0]
	for _, j := range jobs {
		if j.DeviceID == device {
			filtered = append(filtered, j)
		}
	}
	return filtered
}

func anyJobHasVersion(jobs []runJobRecord) bool {
	for _, j := range jobs {
		if j.ScriptVersion != "" {
			return true
		}
	}
	return false
}

func anyJobHasResultCode(jobs []runJobRecord) bool {
	for _, j := range jobs {
		if j.ResultCode != "" {
			return true
		}
	}
	return false
}

// anyJobHasResultDetail reports whether a job carries the controller's words for
// its result: a result_detail or a note.
func anyJobHasResultDetail(jobs []runJobRecord) bool {
	for _, j := range jobs {
		if j.ResultDetail != "" || j.Note != "" {
			return true
		}
	}
	return false
}

// jobResultCell is a job's RESULT cell. The controller owns the operator-facing
// text for an outcome, so its result_detail wins, with every control character
// (ESC, tab, newline) replaced so it can neither reach the terminal nor break the
// table. A job's note is shown the same way. Without either, the CLI words the
// result code.
func jobResultCell(j runJobRecord) string {
	if j.ResultDetail != "" {
		return sanitizeTerminal(j.ResultDetail)
	}
	if j.Note != "" {
		return sanitizeTerminal(j.Note)
	}
	return jobResultText(j.ResultCode)
}

// jobResultText words a job's result code: a known code maps to fixed words, and
// an unknown one is printed quoted by stewardActionResultText. It is the RESULT
// cell only for a job with no result_detail (see jobResultCell).
func jobResultText(code string) string {
	if code == "" {
		return "-"
	}
	return stewardActionResultText(code)
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func printRunJobsTable(out io.Writer, jobs []runJobRecord) error {
	versioned := anyJobHasVersion(jobs)
	coded := anyJobHasResultCode(jobs) || anyJobHasResultDetail(jobs)
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	header := "DEVICE\tSTATUS\tJOB ID\tEXECUTION ID"
	rule := "------\t------\t------\t------------"
	if versioned {
		header += "\tVERSION\tHASH"
		rule += "\t-------\t----"
	}
	if coded {
		header += "\tRESULT"
		rule += "\t------"
	}
	if _, err := fmt.Fprintln(w, header); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, rule); err != nil {
		return err
	}
	for _, j := range jobs {
		row := fmt.Sprintf("%s\t%s\t%s\t%s", j.DeviceID, j.Status, j.JobID, j.ExecutionID)
		if versioned {
			row += fmt.Sprintf("\t%s\t%s", dashIfEmpty(j.ScriptVersion), dashIfEmpty(j.ScriptHash))
		}
		if coded {
			row += "\t" + jobResultCell(j)
		}
		if _, err := fmt.Fprintln(w, row); err != nil {
			return err
		}
	}
	return w.Flush()
}

// ---------------------------------------------------------------------------
// run-cancel
// ---------------------------------------------------------------------------

func runRunCancel(_ *cobra.Command, args []string) error {
	runID := args[0]

	client, err := getStewardClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	resp, err := client.doRequest(context.Background(), http.MethodDelete, "/api/v1/runs/"+runID, nil)
	if err != nil {
		return fmt.Errorf("failed to cancel run: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("run %s not found", runID)
	case http.StatusConflict:
		return fmt.Errorf("run %s is already in a terminal state", runID)
	case http.StatusOK:
		fmt.Printf("Run %s cancelled\n", runID)
		return nil
	default:
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("API request failed: %s - %s", resp.Status, string(body))
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// parseRunParams converts "key=value" strings to a map. Returns an error for
// any entry that does not contain exactly one "=".
func parseRunParams(params []string) (map[string]string, error) {
	result := make(map[string]string, len(params))
	for _, p := range params {
		parts := strings.SplitN(p, "=", 2)
		if len(parts) != 2 || parts[0] == "" {
			return nil, fmt.Errorf("invalid parameter %q: expected key=value format", p)
		}
		result[parts[0]] = parts[1]
	}
	return result, nil
}

// readCommandContent returns the raw bytes to sign and execute.
// If arg looks like an existing file path the file is read; otherwise arg
// itself is used as inline content.
func readCommandContent(arg string) ([]byte, error) {
	if _, err := os.Stat(arg); err == nil {
		data, err := os.ReadFile(arg) // #nosec G304 — user-provided path, intentional
		if err != nil {
			return nil, fmt.Errorf("read command file %q: %w", arg, err)
		}
		return data, nil
	}
	return []byte(arg), nil
}

// signCommandContent signs content with the zero-custody CSR-issued payload-signing
// credential (Issue #3696) — the keypair `cfg credential request-signing-cert`
// generates locally and never transmits, distinct from the admin bundle used for mTLS
// transport authentication. The controller never holds this private key at any point:
// it signed only the public half at issuance (features/controller/api/handlers_signing_credential.go).
// The credential is chosen by --signing-credential, the selected authenticator or the active
// connection (signing_credential.go).
func signCommandContent(content []byte) (*commandSignature, error) {
	privKey, certPEM, err := loadSigningCredential()
	if err != nil {
		return nil, err
	}

	var algorithm string
	switch privKey.(type) {
	case *rsa.PrivateKey:
		algorithm = "rsa-sha256"
	case *ecdsa.PrivateKey:
		algorithm = "ecdsa-sha256"
	default:
		return nil, fmt.Errorf("unsupported key type %T in payload-signing credential (expected RSA or ECDSA)", privKey)
	}

	digest, err := hashContent(content, algorithm)
	if err != nil {
		return nil, err
	}

	sigBytes, err := signDigest(digest, privKey, algorithm)
	if err != nil {
		return nil, fmt.Errorf("signing failed: %w", err)
	}

	return &commandSignature{
		Algorithm: algorithm,
		Value:     base64.StdEncoding.EncodeToString(sigBytes),
		PublicKey: string(certPEM),
	}, nil
}

// generateOperatorNonce returns a fresh operatorpayload.Envelope nonce: at least
// operatorNonceBytes of crypto/rand, hex-encoded. Never derived from a counter,
// timestamp, or UUID (Issue #3694 AC) — those are all predictable or reused across
// process restarts, defeating the replay protection a nonce exists to provide.
func generateOperatorNonce() (string, error) {
	buf := make([]byte, operatorNonceBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// buildAndSignEnvelope resolves the fields of an operatorpayload.Envelope binding
// content, shell, and the caller's already-resolved target steward IDs to a fresh
// nonce and a bounded expiry, then signs its canonical bytes with the operator's
// zero-custody payload-signing credential (Issue #3694; credential switched from the
// admin bundle to the CSR-issued key by Issue #3696). Returns the signature to embed
// in the request body alongside the returned envelope, whose Targets/Nonce/ExpiresAt
// the caller forwards as separate request fields so the controller and steward can
// independently verify against the exact bytes that were signed.
func buildAndSignEnvelope(content []byte, shell string, targets []string) (*commandSignature, operatorpayload.Envelope, error) {
	nonce, err := generateOperatorNonce()
	if err != nil {
		return nil, operatorpayload.Envelope{}, err
	}
	envelope := operatorpayload.Envelope{
		Content:   content,
		Shell:     shell,
		Targets:   targets,
		Nonce:     nonce,
		ExpiresAt: time.Now().Add(operatorEnvelopeExpiry).UTC(),
	}
	sig, err := signEnvelope(envelope)
	if err != nil {
		return nil, operatorpayload.Envelope{}, err
	}
	return sig, envelope, nil
}

// signEnvelope signs the canonical bytes of envelope with the payload-signing credential.
func signEnvelope(envelope operatorpayload.Envelope) (*commandSignature, error) {
	canonicalBytes, err := operatorpayload.CanonicalBytes(envelope)
	if err != nil {
		return nil, fmt.Errorf("build operator envelope: %w", err)
	}
	return signCommandContent(canonicalBytes)
}

// parsePrivKeyFromPEM decodes a PEM block and parses a private key in any of
// the three formats `controller --init` may have emitted: PKCS#8 (modern
// default), PKCS#1 RSA (legacy "RSA PRIVATE KEY"), or SEC1 EC ("EC PRIVATE
// KEY"). Tries them in order; returns the first that succeeds.
//
// Earlier versions only tried PKCS#8, which left every admin bundle minted
// before the controller switched its key emitter unable to sign run-command
// requests (surfaced via the #1887 #1852 validation session).
func parsePrivKeyFromPEM(pemData string) (interface{}, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in key data")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, fmt.Errorf("parse private key: not PKCS#8, PKCS#1, or SEC1")
}

// fetchRunRecord calls GET /api/v1/runs/{runID} and returns the parsed record.
func fetchRunRecord(ctx context.Context, client *APIClient, runID string) (*runRecord, error) {
	resp, err := client.Get(ctx, "/api/v1/runs/"+runID)
	if err != nil {
		return nil, fmt.Errorf("failed to poll run: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("run %s not found", runID)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API request failed: %s - %s", resp.Status, string(body))
	}

	var apiResp struct {
		Data runRecord `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&apiResp); err != nil {
		return nil, fmt.Errorf("failed to parse run response: %w", err)
	}
	return &apiResp.Data, nil
}

// defaultStewardExecTimeout is the default --timeout for `cfg steward exec`: how
// long the command may run on the steward.
const defaultStewardExecTimeout = 5 * time.Minute

// stewardExecDispatchMargin is added to the execution timeout for the CLI's own
// wait. It must exceed the dispatcher poll interval (30s) plus the steward
// heartbeat interval (20s) plus jitter so a healthy steward can receive the
// command before the CLI gives up. Overridable in tests so the CLI wait timeout
// can be exercised without a real two-minute wait.
var stewardExecDispatchMargin = 2 * time.Minute

// waitForRun polls GET /api/v1/runs/{runID} every runWaitPollInterval until the
// run reaches a terminal state or the timeout elapses. Progress text is written
// to progressW so callers can route it to stdout or stderr without mutating
// global state.
func waitForRun(ctx context.Context, client *APIClient, runID string, timeout time.Duration, progressW io.Writer) error {
	_, err := waitForRunRecord(ctx, client, runID, timeout, progressW)
	return err
}

// waitForRunRecord is waitForRun that also returns the terminal run record, so a
// caller can decide from it whether the run succeeded (see runOutcomeError).
func waitForRunRecord(ctx context.Context, client *APIClient, runID string, timeout time.Duration, progressW io.Writer) (*runRecord, error) {
	deadline := time.Now().Add(timeout)

	for {
		run, err := fetchRunRecord(ctx, client, runID)
		if err != nil {
			return nil, err
		}

		if isRunTerminal(run.Status) {
			if _, err := fmt.Fprintf(progressW, "Status: %s\n", run.Status); err != nil {
				return nil, fmt.Errorf("failed to write progress: %w", err)
			}
			if _, err := fmt.Fprintf(progressW, "Jobs: %d total, %d completed, %d failed\n", run.JobCount, run.CompletedJobs, run.FailedJobs); err != nil {
				return nil, fmt.Errorf("failed to write progress: %w", err)
			}
			return run, nil
		}

		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out after %s waiting for run %s: run is still in progress on the controller and will continue to execute (status: %s, %d/%d jobs completed)",
				timeout, runID, run.Status, run.CompletedJobs, run.JobCount)
		}

		if _, err := fmt.Fprintf(progressW, "Waiting... status: %s (%d/%d completed)\n", run.Status, run.CompletedJobs, run.JobCount); err != nil {
			return nil, fmt.Errorf("failed to write progress: %w", err)
		}

		select {
		case <-time.After(runWaitPollInterval):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// waitForRunOutcome waits for the run like waitForRun and then returns
// runOutcomeError: an error when the run did not end with every job completed.
// It is the --wait of run-command.
func waitForRunOutcome(ctx context.Context, client *APIClient, runID string, timeout time.Duration, progressW io.Writer) error {
	run, err := waitForRunRecord(ctx, client, runID, timeout, progressW)
	if err != nil {
		return err
	}
	return runOutcomeError(runID, run)
}

// runOutcomeError is nil only for a run that ended completed with every job
// completed; otherwise it names the run's status and how many jobs completed.
func runOutcomeError(runID string, run *runRecord) error {
	if run.Status == "completed" && run.CompletedJobs >= run.JobCount {
		return nil
	}
	return runEndedError(runID, run)
}

// runEndedError says how a run that did not succeed ended: its status and how
// many of its jobs completed.
func runEndedError(runID string, run *runRecord) error {
	return fmt.Errorf("run %s ended %s: %d of %d jobs completed (cfg steward run-result %s shows each job)",
		escapeControl(runID), escapeControl(run.Status), run.CompletedJobs, run.JobCount, escapeControl(runID))
}

func isRunTerminal(status string) bool {
	return status == "completed" || status == "failed" || status == "cancelled"
}
