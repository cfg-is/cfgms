// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The results of a run, as `cfg steward run-result` and `cfg steward run-script --wait`
// show them: per device the exit code, the output and the error text of the script.
// The device supplies the two texts, so neither may drive the reader's terminal.

// printRunReport writes the text report of a run: who signed it, the job table, and one
// block per job with its result, output and error text. A block is headed with the
// device ID, and with the hostname hostnames gives for it (blockDeviceName).
func printRunReport(out io.Writer, runID string, run *runRecord, jobs []runJobRecord, hostnames map[string]string) error {
	if line := runSignedLine(run); line != "" {
		if _, err := fmt.Fprintln(out, line); err != nil {
			return err
		}
	}
	if len(jobs) == 0 {
		_, err := fmt.Fprintln(out, "No jobs found.")
		return err
	}
	if err := printRunJobsTable(out, jobs); err != nil {
		return err
	}
	for _, job := range jobs {
		if _, err := io.WriteString(out, runJobBlock(runID, blockDeviceName(job.DeviceID, hostnames[job.DeviceID]), job)); err != nil {
			return err
		}
	}
	return nil
}

// plainHostname matches a hostname that can stand in a block header: with no space and no
// '=' in it, it cannot look like the header of another device.
var plainHostname = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)

// blockDeviceName is what a job's block is headed with: the device ID, followed by the
// hostname when there is a plain one. The device reports its hostname itself, so the ID
// comes first and any other hostname is left out.
func blockDeviceName(deviceID, hostname string) string {
	if !plainHostname.MatchString(hostname) {
		return escapeControl(deviceID)
	}
	return fmt.Sprintf("%s (%s)", escapeControl(deviceID), hostname)
}

// runJobBlock is one job's block: a header with the device, the result line, and the
// output and the error text, each only when the job has it. An error text that only
// repeats the result_detail of the result line is left out.
func runJobBlock(runID, device string, job runJobRecord) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n=== %s ===\n%s\n", device, runJobResultLine(job))
	writeJobText(&b, "Output", runID, job.DeviceID, job.Output)
	if job.Stderr != job.ResultDetail {
		writeJobText(&b, "Error output", runID, job.DeviceID, job.Stderr)
	}
	return b.String()
}

// jobHasExitCode reports whether the job's exit code is one the script ended with. A job
// with a result_code has the controller's result in its place. The API leaves out an exit
// code of 0, and a script that ends with 0 ends its job completed, so a failed job without
// one had none to report: the script timed out, for example, or did not start.
func jobHasExitCode(job runJobRecord) bool {
	if job.ResultCode != "" {
		return false
	}
	return job.Status == "completed" || (job.Status == "failed" && job.ExitCode != 0)
}

// runJobResultLine is execJobResultLine, except that a job with no exit code to show says
// that it failed without one, or, in a run read while it is in progress, its status.
func runJobResultLine(job runJobRecord) string {
	if job.ResultCode != "" || job.ResultDetail != "" || job.Status == "cancelled" || jobHasExitCode(job) {
		return execJobResultLine(job)
	}
	if job.Status != "failed" {
		return "No result yet: " + escapeControl(job.Status)
	}
	if job.Note != "" {
		return fmt.Sprintf("Failed with no exit code (%s)", sanitizeTerminal(job.Note))
	}
	return "Failed with no exit code"
}

// writeJobText writes one text of a job under its label, each line indented, so no line of
// the text is a line of the report. A terminal that wraps a long line starts the next row
// with the text itself; --device and -o json show one device apart from the others. A text longer than execCLIOutputCap is cut, and a line says so
// and names the command that prints all the controller holds. Empty text writes nothing.
func writeJobText(b *strings.Builder, label, runID, deviceID, text string) {
	if text == "" {
		return
	}
	shown := cutText(text, execCLIOutputCap)
	safe := strings.TrimSuffix(terminalSafeText(shown), "\n")
	fmt.Fprintf(b, "%s:\n  %s\n", label, strings.ReplaceAll(safe, "\n", "\n  "))
	if len(shown) < len(text) {
		fmt.Fprintf(b, "%s cut: the first %d of %d bytes are shown; cfg steward run-result %s --device %s -o json prints all of it\n",
			label, len(shown), len(text), escapeControl(runID), escapeControl(deviceID))
	}
}

// cutText is text, or its longest prefix of at most limit bytes that splits no character.
func cutText(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	for limit > 0 && !utf8.RuneStart(text[limit]) {
		limit--
	}
	return text[:limit]
}

// drivesTerminal reports whether r can move the cursor, start an escape sequence or
// reorder the text around it: a control character other than newline and tab, or a
// Unicode bidirectional control.
func drivesTerminal(r rune) bool {
	return r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r))
}

// terminalSafeText is s with Windows line ends as plain ones and every other character
// that drives the terminal replaced by '?'.
func terminalSafeText(s string) string {
	return maskTerminalControls(strings.ReplaceAll(s, "\r\n", "\n"), "")
}

// maskTerminalControls is s with every character that drives the terminal, except those
// in keep, replaced by '?'.
func maskTerminalControls(s, keep string) string {
	return strings.Map(func(r rune) rune {
		if drivesTerminal(r) && !strings.ContainsRune(keep, r) {
			return '?'
		}
		return r
	}, s)
}

// sanitizeTerminal is s for one line of output: every character that drives the terminal
// is replaced by '?', and so is a newline or a tab, so the text of a steward or of the
// controller can neither start an escape sequence nor forge a line or a column.
func sanitizeTerminal(s string) string {
	return strings.NewReplacer("\n", "?", "\t", "?").Replace(maskTerminalControls(s, ""))
}

// writeTerminalSafeJSON writes v as indented JSON. encoding/json leaves DEL, the C1
// controls and the bidirectional controls as they are; they are written as \u escapes, so
// the document holds the same strings and nothing in it drives a terminal.
func writeTerminalSafeJSON(out io.Writer, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode the run results: %w", err)
	}
	var b strings.Builder
	for _, r := range string(data) {
		if drivesTerminal(r) {
			fmt.Fprintf(&b, "\\u%04x", r)
			continue
		}
		b.WriteRune(r)
	}
	b.WriteByte('\n')
	_, err = io.WriteString(out, b.String())
	return err
}

// jobResultPayload is execJobPayload, with a null exit_code for a job that has none.
func jobResultPayload(job runJobRecord) map[string]any {
	payload := execJobPayload(job)
	if !jobHasExitCode(job) {
		payload["exit_code"] = nil
	}
	return payload
}

// runResultJSON is `run-result -o json`: the run and one object per job.
type runResultJSON struct {
	RunID         string           `json:"run_id"`
	Status        string           `json:"status"`
	SignatureKind string           `json:"signature_kind,omitempty"`
	SignedBy      string           `json:"signed_by,omitempty"`
	SignedByName  string           `json:"signed_by_name,omitempty"`
	Jobs          []map[string]any `json:"jobs"`
}

func printRunResultJSON(out io.Writer, runID string, run *runRecord, jobs []runJobRecord) error {
	doc := runResultJSON{RunID: runID, Status: run.Status, SignatureKind: run.SignatureKind,
		SignedBy: run.SignedBy, SignedByName: run.SignedByName, Jobs: make([]map[string]any, 0, len(jobs))}
	for _, job := range jobs {
		entry := jobResultPayload(job)
		entry["job_id"] = job.JobID
		entry["device_id"] = job.DeviceID
		entry["execution_id"] = job.ExecutionID
		entry["script_version"] = job.ScriptVersion
		entry["script_hash"] = job.ScriptHash
		doc.Jobs = append(doc.Jobs, entry)
	}
	return writeTerminalSafeJSON(out, doc)
}

// waitAndReportRunScript is run-script --wait: it waits for the run, prints its results
// (the report of run-result, or with --json one entry per device) and then returns an
// error when the run, or a matched steward, has no completed job. With --json the
// progress goes to stderr, so stdout holds the JSON only.
func waitAndReportRunScript(ctx context.Context, client *APIClient, matches []StewardInfo, execID, runID string) error {
	progress := io.Writer(os.Stdout)
	if stewardRunScriptJSONOutput {
		progress = os.Stderr
	}
	if _, err := fmt.Fprintf(progress, "Run ID: %s\nExecution ID: %s\n", runID, execID); err != nil {
		return fmt.Errorf("failed to write progress: %w", err)
	}
	run, err := waitForRunRecord(ctx, client, runID, stewardRunWaitTimeout, progress)
	if err != nil {
		return err
	}
	jobs, err := fetchRunJobs(ctx, client, runID)
	if err != nil {
		return fmt.Errorf("run %s ended %s, but its results could not be read: %w", escapeControl(runID), escapeControl(run.Status), err)
	}
	if stewardRunScriptJSONOutput {
		err = writeTerminalSafeJSON(os.Stdout, runScriptResultEntries(matches, execID, runID, jobs))
	} else if _, err = fmt.Fprintln(os.Stdout); err == nil {
		err = printRunReport(os.Stdout, runID, run, jobs, stewardHostnames(matches))
	}
	if err != nil {
		return err
	}
	if err := runOutcomeError(runID, run); err != nil {
		return err
	}
	return missingJobsError(matches, jobs)
}

// stewardHostnames maps each steward's ID to the hostname in its DNA.
func stewardHostnames(stewards []StewardInfo) map[string]string {
	names := make(map[string]string, len(stewards))
	for _, m := range stewards {
		if m.DNA != nil {
			names[m.ID] = m.DNA.Hostname
		}
	}
	return names
}

// stewardKeys maps each steward's ID to its key (stewardKey).
func stewardKeys(stewards []StewardInfo) map[string]string {
	keys := make(map[string]string, len(stewards))
	for _, m := range stewards {
		keys[m.ID] = stewardKey(m)
	}
	return keys
}

// runScriptResultEntries is the --json output of run-script --wait: one entry per job, in
// the job order, keyed as the entries of --json without --wait (the device ID when cfg
// could not list the stewards), then one failed entry per matched steward with no job.
func runScriptResultEntries(matches []StewardInfo, execID, runID string, jobs []runJobRecord) []KeyedOutputEntry {
	keys := stewardKeys(matches)
	entries := make([]KeyedOutputEntry, 0, len(jobs))
	for _, job := range jobs {
		payload := jobResultPayload(job)
		payload["run_id"] = runID
		payload["execution_id"] = execID
		key, listed := keys[job.DeviceID]
		if !listed {
			key = job.DeviceID
		}
		entry := KeyedOutputEntry{Key: key, Success: job.Status == "completed"}
		data, err := json.Marshal(payload)
		if err != nil {
			entry.Success, entry.Error = false, err.Error()
		} else {
			entry.Payload = data
		}
		entries = append(entries, entry)
	}
	for _, m := range matchesWithoutJob(matches, jobs) {
		entries = append(entries, KeyedOutputEntry{Key: stewardKey(m), Error: fmt.Sprintf("no job record returned for steward %s", m.ID)})
	}
	return entries
}

// matchesWithoutJob is the matched stewards that no job of the run names.
func matchesWithoutJob(matches []StewardInfo, jobs []runJobRecord) []StewardInfo {
	hasJob := make(map[string]bool, len(jobs))
	for _, job := range jobs {
		hasJob[job.DeviceID] = true
	}
	var missing []StewardInfo
	for _, m := range matches {
		if !hasJob[m.ID] {
			missing = append(missing, m)
		}
	}
	return missing
}

// missingJobsError names the matched stewards the run has no job for; nil when each has one.
func missingJobsError(matches []StewardInfo, jobs []runJobRecord) error {
	missing := matchesWithoutJob(matches, jobs)
	if len(missing) == 0 {
		return nil
	}
	names := make([]string, 0, len(missing))
	for _, m := range missing {
		names = append(names, escapeControl(stewardKey(m)))
	}
	return fmt.Errorf("the run has no job for %d of %d matched stewards: %s", len(missing), len(matches), strings.Join(names, ", "))
}
