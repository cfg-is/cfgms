// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package cmd implements the CLI commands for cfg
package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

var (
	jobURL         string
	jobTLSInsecure bool
	jobServerName  string

	jobSelector  string
	jobBatchSize int
	jobYes       bool
)

// jobCmd is the parent command for job subcommands.
var jobCmd = &cobra.Command{
	Use:   "job",
	Short: "Submit, monitor, pause, resume and cancel rolling-batch jobs",
	Long: `Commands for submitting and monitoring fleet-wide rolling batch update jobs
('submit', 'status') and for controlling a job that is in flight: 'pause' holds the
next wave, 'resume' releases it, and 'cancel' stops the job for good.`,
}

// jobSubmitCmd submits a new rolling-batch job to the controller.
var jobSubmitCmd = &cobra.Command{
	Use:   "submit",
	Short: "Submit a rolling-batch job",
	Long: `Resolve a fleet selector, partition stewards into batches, and dispatch a
ConfigSync command to each batch in sequence. Exits 0 after printing the job ID.

Examples:
  cfg job submit --selector "tag:prod" --batch-size 5 --url https://controller.example.com
  cfg job submit --selector "all" --url https://controller.example.com`,
	RunE: runJobSubmit,
}

// jobStatusCmd polls the status of an existing batch job.
var jobStatusCmd = &cobra.Command{
	Use:   "status <job-id>",
	Short: "Show the status of a batch job",
	Long: `Print the current status and step table for a batch job.

The job-id is returned by 'cfg job submit'.

Examples:
  cfg job status <job-id> --url https://controller.example.com`,
	Args: cobra.ExactArgs(1),
	RunE: runJobStatus,
}

// jobPauseCmd pauses a running batch job.
var jobPauseCmd = &cobra.Command{
	Use:   "pause <job-id>",
	Short: "Pause a running batch job",
	Long: `Hold a running batch job before its next wave. Waves already dispatched finish.

Examples:
  cfg job pause <job-id> --url https://controller.example.com`,
	Args: cobra.ExactArgs(1),
	RunE: jobControlRunE("pause"),
}

// jobResumeCmd resumes a paused batch job.
var jobResumeCmd = &cobra.Command{
	Use:   "resume <job-id>",
	Short: "Resume a paused batch job",
	Long: `Release a paused batch job so it dispatches its next wave.

Examples:
  cfg job resume <job-id> --url https://controller.example.com`,
	Args: cobra.ExactArgs(1),
	RunE: jobControlRunE("resume"),
}

// jobCancelCmd cancels a batch job.
var jobCancelCmd = &cobra.Command{
	Use:   "cancel <job-id>",
	Short: "Cancel a batch job",
	Long: `Stop a batch job. A cancelled job cannot be resumed, so the command asks for
confirmation first; --yes skips the question.

Examples:
  cfg job cancel <job-id> --url https://controller.example.com
  cfg job cancel <job-id> --yes --url https://controller.example.com`,
	Args: cobra.ExactArgs(1),
	RunE: jobControlRunE("cancel"),
}

func init() {
	jobSubmitCmd.Flags().StringVar(&jobURL, "url", "", "Controller API URL (env: CFGMS_API_URL)")
	jobSubmitCmd.Flags().BoolVar(&jobTLSInsecure, "tls-insecure", false, "Skip TLS verification (development only, env: CFGMS_TLS_INSECURE)")
	jobSubmitCmd.Flags().StringVar(&jobServerName, "server-name", "", "Override TLS server name for certificate verification")
	jobSubmitCmd.Flags().StringVar(&jobSelector, "selector", "", "Fleet selector expression (required)")
	jobSubmitCmd.Flags().IntVar(&jobBatchSize, "batch-size", 10, "Number of stewards per batch wave")
	_ = jobSubmitCmd.MarkFlagRequired("selector")

	jobStatusCmd.Flags().StringVar(&jobURL, "url", "", "Controller API URL (env: CFGMS_API_URL)")
	jobStatusCmd.Flags().BoolVar(&jobTLSInsecure, "tls-insecure", false, "Skip TLS verification (development only, env: CFGMS_TLS_INSECURE)")
	jobStatusCmd.Flags().StringVar(&jobServerName, "server-name", "", "Override TLS server name for certificate verification")

	for _, c := range []*cobra.Command{jobPauseCmd, jobResumeCmd, jobCancelCmd} {
		c.Flags().StringVar(&jobURL, "url", "", "Controller API URL (env: CFGMS_API_URL)")
		c.Flags().BoolVar(&jobTLSInsecure, "tls-insecure", false, "Skip TLS verification (development only, env: CFGMS_TLS_INSECURE)")
		c.Flags().StringVar(&jobServerName, "server-name", "", "Override TLS server name for certificate verification")
		c.Flags().BoolVarP(&jobYes, "yes", "y", false, "Skip the confirmation prompt (only cancel asks)")
	}

	jobCmd.AddCommand(jobSubmitCmd, jobStatusCmd, jobPauseCmd, jobResumeCmd, jobCancelCmd)
}

// getJobClient creates an API client using an active session or an admin mTLS bundle.
func getJobClient() (*APIClient, error) {
	apiURL := strings.TrimSuffix(jobURL, "/")
	if apiURL == "" {
		apiURL = os.Getenv("CFGMS_API_URL")
	}

	tlsInsecure := jobTLSInsecure
	if !tlsInsecure {
		tlsInsecure = os.Getenv("CFGMS_TLS_INSECURE") == "true"
	}
	serverName := jobServerName

	return requireSessionOrBundleClient(apiURL, tlsInsecure, serverName)
}

// jobSubmitBody is the JSON body for POST /api/v1/jobs.
type jobSubmitBody struct {
	Selector  string `json:"selector"`
	BatchSize int    `json:"batch_size"`
}

// jobStatusStep is one step entry from GET /api/v1/jobs/{id}.
type jobStatusStep struct {
	Index         int        `json:"Index"`
	StewardIDs    []string   `json:"StewardIDs"`
	Status        string     `json:"Status"`
	StartedAt     *time.Time `json:"StartedAt"`
	CompletedAt   *time.Time `json:"CompletedAt"`
	FailedIDs     []string   `json:"FailedIDs"`
	RollbackJobID string     `json:"RollbackJobID"`
}

// jobStatusBody is the job record from GET /api/v1/jobs/{id}.
type jobStatusBody struct {
	ID        string          `json:"ID"`
	TenantID  string          `json:"TenantID"`
	Selector  string          `json:"Selector"`
	Status    string          `json:"Status"`
	Steps     []jobStatusStep `json:"Steps"`
	CreatedAt time.Time       `json:"CreatedAt"`
	UpdatedAt time.Time       `json:"UpdatedAt"`

	PauseReason    string                 `json:"PauseReason"`
	ControlActions []jobStatusControlItem `json:"ControlActions"`
}

// jobStatusControlItem is one pause, resume or cancel recorded on a job.
type jobStatusControlItem struct {
	Action string    `json:"Action"`
	Actor  string    `json:"Actor"`
	At     time.Time `json:"At"`
}

func runJobSubmit(_ *cobra.Command, _ []string) error {
	client, err := getJobClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	body, err := json.Marshal(jobSubmitBody{
		Selector:  jobSelector,
		BatchSize: jobBatchSize,
	})
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := client.doRequest(context.Background(), http.MethodPost, "/api/v1/jobs", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to submit job: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusAccepted {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("job submission failed (%s): %s", resp.Status, string(respBody))
	}

	// The controller wraps responses in APIResponse.Data.
	var envelope struct {
		Data struct {
			JobID       string `json:"job_id"`
			Status      string `json:"status"`
			TargetCount int    `json:"target_count"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return fmt.Errorf("failed to parse response: %w", err)
	}

	fmt.Printf("Job ID:       %s\n", envelope.Data.JobID)
	fmt.Printf("Status:       %s\n", envelope.Data.Status)
	fmt.Printf("Target count: %d\n", envelope.Data.TargetCount)
	return nil
}

func runJobStatus(_ *cobra.Command, args []string) error {
	jobID := args[0]

	// url.PathEscape prevents path-injection via the job ID.
	statusPath := "/api/v1/jobs/" + url.PathEscape(jobID)

	client, err := getJobClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	resp, err := client.doRequest(context.Background(), http.MethodGet, statusPath, nil)
	if err != nil {
		return fmt.Errorf("failed to get job status: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("job %q not found", jobID)
	}
	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("unexpected response (%s): %s", resp.Status, string(respBody))
	}

	// The job record fields are JSON-encoded directly as struct field names (Go default).
	var envelope struct {
		Data jobStatusBody `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return fmt.Errorf("failed to parse response: %w", err)
	}

	job := envelope.Data

	fmt.Printf("Job ID:  %s\n", job.ID)
	fmt.Printf("Status:  %s\n", job.Status)
	fmt.Printf("Tenant:  %s\n", job.TenantID)
	fmt.Printf("Selector: %s\n", job.Selector)
	if job.Status == "paused" {
		fmt.Printf("Pause reason: %s\n", pauseReasonText(job.PauseReason))
	}
	fmt.Println()

	printJobSteps(job.Steps)
	printJobControlActions(job.ControlActions)
	return nil
}

func pauseReasonText(reason string) string {
	if reason == "" {
		return "-"
	}
	return escapeControl(reason)
}

func printJobSteps(steps []jobStatusStep) {
	if len(steps) == 0 {
		fmt.Println("No steps yet.")
		return
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "STEP\tSTATUS\tSTEWARDS\tFAILED IDS\tROLLBACK JOB")
	for _, step := range steps {
		failedStr := strings.Join(step.FailedIDs, ",")
		if failedStr == "" {
			failedStr = "-"
		}
		rollbackStr := "-"
		if step.RollbackJobID != "" {
			rollbackStr = escapeControl(step.RollbackJobID)
		}
		_, _ = fmt.Fprintf(tw, "%d\t%s\t%d\t%s\t%s\n",
			step.Index,
			step.Status,
			len(step.StewardIDs),
			failedStr,
			rollbackStr,
		)
	}
	_ = tw.Flush()
}

func printJobControlActions(actions []jobStatusControlItem) {
	if len(actions) == 0 {
		return
	}
	fmt.Println()
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ACTION\tACTOR\tTIME")
	for _, a := range actions {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", escapeControl(a.Action), escapeControl(a.Actor), a.At.UTC().Format(time.RFC3339))
	}
	_ = tw.Flush()
}

// jobControlRunE returns the run function of the verb that POSTs /api/v1/jobs/{id}/<action>.
func jobControlRunE(action string) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		return runJobControl(cmd, action, args[0])
	}
}

func runJobControl(cmd *cobra.Command, action, jobID string) error {
	if action == "cancel" && !jobYes {
		if !confirmJobCancel(cmd, jobID) {
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "Nothing was cancelled.")
			return fmt.Errorf("aborted")
		}
	}

	client, err := commandGroupClient(jobURL, jobTLSInsecure, jobServerName)
	if err != nil {
		return err
	}

	// url.PathEscape prevents path-injection via the job ID.
	path := "/api/v1/jobs/" + url.PathEscape(jobID) + "/" + action
	raw, err := envelopeCall(client, http.MethodPost, path, nil, func(resp *http.Response) error {
		return jobControlError(action, resp)
	})
	if err != nil {
		return err
	}
	var job jobStatusBody
	if err := json.Unmarshal(raw, &job); err != nil {
		return fmt.Errorf("job %s: failed to parse response", action)
	}

	fmt.Printf("Job ID:  %s\n", escapeControl(job.ID))
	fmt.Printf("Status:  %s\n", escapeControl(job.Status))
	if job.Status == "paused" {
		fmt.Printf("Pause reason: %s\n", pauseReasonText(job.PauseReason))
	}
	return nil
}

// confirmJobCancel asks on stderr whether to cancel and reads one line from
// cmd.InOrStdin(); anything but y or yes, a bare Enter included, declines.
func confirmJobCancel(cmd *cobra.Command, jobID string) bool {
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Cancel job %s? A cancelled job cannot be resumed. [y/N]: ", escapeControl(jobID))
	line, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes"
}

// jobControlError renders a non-2xx job control answer: the server's message when the
// body is the error envelope, the HTTP status text otherwise.
func jobControlError(action string, resp *http.Response) error {
	status := fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	return fmt.Errorf("job %s failed (%s)%s", action, status, serverMessageSuffix(resp))
}
