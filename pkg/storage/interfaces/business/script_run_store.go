// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package business

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// ErrScriptRunNotFound is returned by ScriptRunStore.GetRun when no run exists.
var ErrScriptRunNotFound = errors.New("script run not found")

// ErrExecutionGrantNotFound is returned by ScriptRunStore.LookupGrant when no
// unexpired grant exists for the (device, execution) pair.
var ErrExecutionGrantNotFound = errors.New("execution grant not found or expired")

// ErrExecutionGrantConsumed is returned by ScriptRunStore.LookupGrant when the
// grant exists but has already been consumed.
var ErrExecutionGrantConsumed = errors.New("execution grant already consumed")

// Run kinds. An empty Kind is stored and read back as ScriptRunKindScript.
const (
	ScriptRunKindScript        = "script"
	ScriptRunKindStewardAction = "steward_action"
)

// ScriptRun is the durable record for one multi-steward script, command or
// steward-action run. Status values and the filter encoding are owned by the
// run feature; the store persists them verbatim.
type ScriptRun struct {
	RunID         string
	TenantID      string
	CreatedBy     string
	CreatedAt     time.Time
	Status        string
	FilterJSON    []byte
	ScriptRef     string
	InlineContent string
	Shell         string
	JobCount      int
	CompletedJobs int
	FailedJobs    int
	// Kind is ScriptRunKindScript or ScriptRunKindStewardAction. Empty is stored
	// as ScriptRunKindScript, so runs created before this field read back as script.
	Kind string
	// ActionJSON is {verb, target_kind, target_name, parameters} for a
	// steward-action run; empty for a script run.
	ActionJSON []byte

	ScriptVersion string
	ScriptHash    string
	// ScriptVersionRequested is the version the caller named; empty means the caller asked for the latest.
	ScriptVersionRequested string
	// WorkflowExecutionID and WorkflowName name the workflow execution whose script
	// step started the run; both are empty for any other run.
	WorkflowExecutionID string
	WorkflowName        string
	// SignatureKind is the kind of proof of the person's signature over a run now
	// of a library script (RunSignatureKindPasskey or RunSignatureKindCertificate),
	// recorded when the run is created. It is empty for every other run and for a
	// run stored before the field existed. Only the kind is stored, never the
	// signature itself.
	SignatureKind string
}

// Signature kinds of ScriptRun.SignatureKind.
const (
	// RunSignatureKindPasskey is a run signed with a WebAuthn assertion.
	RunSignatureKindPasskey = "passkey"
	// RunSignatureKindCertificate is a run signed with an X.509 operator certificate.
	RunSignatureKindCertificate = "certificate"
)

// SealedScriptRunTextPrefix starts every ScriptRun.InlineContent that is
// encrypted. A text in the older form does not start with it.
const SealedScriptRunTextPrefix = `{"cfgms_sealed_run_text":`

// ScriptRunText is the InlineContent of one run as it is stored.
type ScriptRunText struct {
	RunID, TenantID, Text string
}

// ScriptRunTextUpgradeStore is implemented by a ScriptRunStore that nodes of an
// earlier build, which store the older form, may share. A store that does not
// implement it holds encrypted texts only.
type ScriptRunTextUpgradeStore interface {
	// SealedTextAllowed reports whether every node that can use the store reads
	// encrypted texts. Until it does, the caller stores the older form. Once true
	// it stays true: an earlier node that starts later is refused by the store.
	SealedTextAllowed(ctx context.Context) (bool, error)
	// AllowSealedText makes SealedTextAllowed true when no node that cannot read
	// encrypted texts uses the store any more, and returns the new answer. It may
	// wait for a lock, so callers use it in background work.
	AllowSealedText(ctx context.Context) (bool, error)
	// ListUnsealedText returns up to limit runs, in any state, whose text is not
	// empty and not encrypted and whose RunID sorts after afterRunID (empty lists
	// from the start), ordered by RunID.
	ListUnsealedText(ctx context.Context, afterRunID string, limit int) ([]ScriptRunText, error)
	// ReplaceText overwrites the text of the run with sealed when it still is old,
	// and otherwise changes nothing.
	ReplaceText(ctx context.Context, runID, old, sealed string) error
}

// ScriptRunJob tracks one steward's share of a ScriptRun.
type ScriptRunJob struct {
	JobID       string
	RunID       string
	DeviceID    string
	ExecutionID string
	Status      string
	CreatedAt   time.Time
	CompletedAt *time.Time
	Output      string
	Stderr      string
	ExitCode    int
	// ResultCode is the steward-action outcome (ok, self_protect, process_changed,
	// unsupported, failed, expired, no_result); empty for script jobs.
	ResultCode string
	// DispatchedAt is when a steward-action job was handed to its steward.
	DispatchedAt *time.Time

	ScriptVersion string
	ScriptHash    string
	// APIAccessWithheld records that the result the device reported came from a
	// command that left out the cfg API scope its script declares, because the
	// steward was locked: SettleJobAPIAccess sets it as the result arrives.
	APIAccessWithheld bool
}

// NarrowGrantScope returns the entries of held that decided also holds, in held's
// order and never nil: the scope of a live grant whose execution is dispatched
// again with the scope decided then. A live grant is narrowed, never widened.
func NarrowGrantScope(held, decided []string) []string {
	in := make(map[string]bool, len(decided))
	for _, p := range decided {
		in[p] = true
	}
	out := make([]string, 0, len(held))
	for _, p := range held {
		if in[p] {
			out = append(out, p)
		}
	}
	return out
}

// Run origin kinds (Epic #6900): what started a run.
const (
	// RunOriginPerson is a person's account: a manual run (a run now) or a direct
	// script run.
	RunOriginPerson = "person"
	// RunOriginAPIKey is an API key that started a manual run or a direct script run.
	RunOriginAPIKey = "api_key"
	// RunOriginTrigger is a schedule or event trigger a person set up, fired or run now.
	RunOriginTrigger = "trigger"
	// RunOriginGrant is an automation grant.
	RunOriginGrant = "grant"
)

// RunOrigin is what started a run. It is recorded when the run starts and travels
// with the run's workflow execution, its queue entries and its relay grants, so that
// each relay call, each dispatch and each workflow step can decide whether the origin
// is still live (Epic #6900). It never comes from workflow input or a request body.
type RunOrigin struct {
	// Kind is one of the RunOrigin* kinds.
	Kind string `json:"kind"`
	// ID is the account ID, API key ID, trigger ID or grant ID.
	ID string `json:"id"`
	// Tenant is the tenant that holds the grant (grant origin) or the trigger
	// (trigger origin). Empty for a person or an API key.
	Tenant string `json:"tenant,omitempty"`
	// Owner is the trigger's owner when it fired (trigger origin). A trigger claimed
	// by someone else since is a new set-up: its earlier runs are no longer live.
	Owner string `json:"owner,omitempty"`
	// Permission is the permission a person's or an API key's start needed in the
	// run tenant. Empty means workflow:execute.
	Permission string `json:"permission,omitempty"`
	// StartedAt is when the run started. A revocation is permanent for a run that
	// started before it: an account, an API key, a trigger or a trigger's owner
	// disabled at or after StartedAt stays revoked for this run when re-enabled.
	StartedAt time.Time `json:"started_at,omitempty"`
	// AuthorizedAt is the trigger's set-up time when it fired (trigger origin),
	// compared exactly: a trigger set up again since (claimed, updated, or deleted and
	// created again under the same id) is a new set-up, whose runs are not this one.
	AuthorizedAt time.Time `json:"authorized_at,omitempty"`
	// By is the person (or API key) who ran a trigger now when that is not its
	// owner (trigger origin): the run stays live only while both are.
	By *RunOrigin `json:"by,omitempty"`
	// RunSignature is the person's signature over this run of a library script,
	// verified by the controller when the run now started (person origin of a
	// top-level run now of script-run-<id> only). Every steward the run reaches
	// verifies it before the script starts. Absent on every other run and on a record
	// written before the field existed (N-1 reads ignore it).
	RunSignature *RunSignature `json:"run_signature,omitempty"`
}

// RunSignature is a person's operator signature over one run of a library script
// (operatorpayload.LibraryRunShell over operatorpayload.LibraryRunContent), as the
// controller verified it: the signed run (script id, script hash, interpreter,
// parameter values, and the names of the parameters the controller fills at
// dispatch), the envelope coordinates (targets, nonce, expiry, execution context)
// and exactly one proof, X.509 (Algorithm, Value, PublicKey) or WebAuthn (the
// standard-base64 assertion fields). The target steward re-verifies all of it; the
// controller forwards it intact and never re-signs it.
type RunSignature struct {
	ScriptID     string            `json:"script_id"`
	ScriptSHA256 string            `json:"script_sha256"`
	Shell        string            `json:"shell"`
	Parameters   map[string]string `json:"parameters,omitempty"`
	// ControllerParameters are the names of the declared parameters whose values
	// the controller fills at dispatch (operatorpayload.LibraryRun.ControllerParameters),
	// sorted; nil when there are none.
	ControllerParameters []string  `json:"controller_parameters,omitempty"`
	Targets              []string  `json:"targets"`
	Nonce                string    `json:"nonce"`
	ExpiresAt            time.Time `json:"expires_at"`
	ExecutionContext     string    `json:"execution_context,omitempty"`

	Algorithm string `json:"algorithm,omitempty"`
	Value     string `json:"value,omitempty"`
	PublicKey string `json:"public_key,omitempty"`

	WebAuthnAuthenticatorData string `json:"webauthn_authenticator_data,omitempty"`
	WebAuthnClientDataJSON    string `json:"webauthn_client_data_json,omitempty"`
	WebAuthnSignature         string `json:"webauthn_signature,omitempty"`
	WebAuthnCredentialID      string `json:"webauthn_credential_id,omitempty"`
}

// IsWebAuthn reports whether the signature's proof is a WebAuthn assertion.
func (s *RunSignature) IsWebAuthn() bool {
	return s != nil && s.WebAuthnSignature != ""
}

// Known reports whether o is a complete origin of a known kind. An origin that is not
// known (a record written before origins were recorded, or none at all) is never live.
func (o RunOrigin) Known() bool {
	if o.ID == "" {
		return false
	}
	switch o.Kind {
	case RunOriginPerson, RunOriginAPIKey:
		return true
	case RunOriginTrigger:
		return o.Tenant != "" && o.Owner != ""
	case RunOriginGrant:
		return o.Tenant != ""
	}
	return false
}

// EncodeRunOrigin returns the stored form of o: its JSON, or "" for an origin that
// is not known.
func EncodeRunOrigin(o RunOrigin) string {
	if !o.Known() {
		return ""
	}
	b, err := json.Marshal(o)
	if err != nil {
		return ""
	}
	return string(b)
}

// DecodeRunOrigin reads a stored origin. An empty, unreadable or incomplete value is
// the zero origin, which is not known.
func DecodeRunOrigin(stored string) RunOrigin {
	var o RunOrigin
	if stored == "" || json.Unmarshal([]byte(stored), &o) != nil || !o.Known() {
		return RunOrigin{}
	}
	return o
}

// ExecutionGrant is a per-execution API access grant created at dispatch time.
type ExecutionGrant struct {
	DeviceID    string
	TenantID    string
	ExecutionID string
	Scope       []string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	Consumed    bool
	// Origin is the origin of the run the execution belongs to, recorded when the
	// grant is first created and never changed by a re-create. A grant stored before
	// origins were recorded reads the zero origin, and the relay refuses it.
	Origin RunOrigin
	// MaxLifetime bounds a grant revived after a failed send (see
	// ScriptRunStore.CreateExecutionGrant): its expiry never passes the first
	// CreatedAt + MaxLifetime. Zero bounds it by its own lifetime,
	// ExpiresAt - CreatedAt. Only read by CreateExecutionGrant; not stored.
	MaxLifetime time.Duration
}

// ScriptRunStore persists script runs, their per-steward jobs, and execution
// grants. In cluster mode it is backed by the shared database so that a run
// created on one controller node is visible to, and completable by, every
// node (Issue #4528): a steward reports results only to the node holding its
// session, which need not be the node that accepted the run.
type ScriptRunStore interface {
	CreateRun(ctx context.Context, run *ScriptRun) error
	CreateJob(ctx context.Context, job *ScriptRunJob) error
	// GetRun returns ErrScriptRunNotFound when runID does not exist.
	GetRun(ctx context.Context, runID string) (*ScriptRun, error)
	// ListRuns returns runs newest first, and runs created at the same time by run ID,
	// so their order is the same on every page. An empty tenantID lists every tenant.
	ListRuns(ctx context.Context, tenantID string, limit, offset int) ([]*ScriptRun, error)
	// ListRunJobs returns a run's jobs oldest first.
	ListRunJobs(ctx context.Context, runID string) ([]*ScriptRunJob, error)
	// UpdateJobStatus sets status, sets executionID when non-empty, and sets
	// completed_at when completedAt is non-nil. A job already closed (see
	// UpdateJobResult) is left untouched, which is not an error.
	UpdateJobStatus(ctx context.Context, jobID, status, executionID string, completedAt *time.Time) error
	// UpdateJobResult is UpdateJobStatus plus the captured execution result. It
	// is a compare-and-set on a non-terminal job (anything but completed, failed,
	// cancelled, expired or no_result) and reports whether the row changed; a
	// result arriving for a job already closed is left untouched.
	UpdateJobResult(ctx context.Context, jobID, status, executionID, output, stderr string, exitCode int, completedAt *time.Time) (changed bool, err error)
	// UpdateJobResultCode records a steward-action result code on a job without
	// touching the job's status or captured output. Like UpdateJobResult it only
	// changes a non-terminal job and reports whether the row changed.
	UpdateJobResultCode(ctx context.Context, jobID, code string) (changed bool, err error)
	// MarkJobDispatched is a compare-and-set from "pending" to "dispatched" that
	// stamps dispatched_at. It reports whether the row changed; a job that is no
	// longer pending (e.g. already expired by a sweep) is left untouched.
	MarkJobDispatched(ctx context.Context, jobID string, at time.Time) (changed bool, err error)
	// ListStaleActionJobs returns steward-action jobs, across all runs and
	// tenants, with no result that are still "pending" and were created before
	// pendingBefore, or "dispatched" before dispatchedBefore.
	ListStaleActionJobs(ctx context.Context, pendingBefore, dispatchedBefore time.Time) ([]*ScriptRunJob, error)
	// ExpireJobIfStatus is a compare-and-set: it moves the job to the terminal
	// status resultCode (with that result code and completed_at = at) only when
	// the job's current status equals fromStatus, and reports whether the row
	// changed. A detail that is not empty is stored as the job's stderr. Exactly
	// one of several concurrent callers sees changed == true.
	ExpireJobIfStatus(ctx context.Context, jobID, fromStatus, resultCode, detail string, at time.Time) (changed bool, err error)
	// StampJobSent records at as the dispatched_at of a "pending" job that has
	// none, which stays pending: the time its command was first handed to the
	// steward. It is a compare-and-set and reports whether this call set it.
	StampJobSent(ctx context.Context, jobID string, at time.Time) (changed bool, err error)
	// ClearJobSent is a compare-and-set that removes the dispatched_at of a
	// "pending" job when it equals at, and reports whether the row changed. at
	// must carry no more than microsecond precision.
	ClearJobSent(ctx context.Context, jobID string, at time.Time) (changed bool, err error)
	// RecordJobWithheldCommand is a compare-and-set that records commandID as the
	// latest command of a "pending" job that leaves out the cfg API scope its
	// script declares, keeping the command it replaces as the previous one. It
	// reports whether the row changed: false when the job is missing, not pending
	// or already records commandID as its latest.
	RecordJobWithheldCommand(ctx context.Context, jobID, commandID string) (changed bool, err error)
	// RestoreJobWithheldCommand undoes RecordJobWithheldCommand for a command
	// that was never sent: when commandID is still the latest withheld command of
	// a "pending" job, the previous one becomes the latest again. It reports
	// whether the row changed.
	RestoreJobWithheldCommand(ctx context.Context, jobID, commandID string) (changed bool, err error)
	// SettleJobAPIAccess sets APIAccessWithheld of a "pending" job to whether
	// reportingCommandID, the command whose script reported the job's result, is
	// one of the two withheld commands the job records. An empty
	// reportingCommandID (the script did not run) sets it false. It reports
	// whether the job was pending, so that the value was written.
	SettleJobAPIAccess(ctx context.Context, jobID, reportingCommandID string) (pending bool, err error)
	// ExpireUnsentJob is a compare-and-set that closes a "pending" job with no
	// dispatched_at as "expired" (status and result code), stores detail as its
	// stderr, completed at at, and reports whether the row changed.
	ExpireUnsentJob(ctx context.Context, jobID, detail string, at time.Time) (changed bool, err error)
	// SetJobExecution is a compare-and-set that records executionID as the
	// execution of a "pending" job, for a retry queued under a new execution id,
	// and reports whether the row changed.
	SetJobExecution(ctx context.Context, jobID, executionID string) (changed bool, err error)
	// ListOpenScriptJobs returns, across all tenants, the "pending" jobs of script
	// runs (inline command and library script, not steward actions) that have no
	// completed_at, have an execution id and were created before createdBefore,
	// oldest first.
	ListOpenScriptJobs(ctx context.Context, createdBefore time.Time) ([]*ScriptRunJob, error)
	// ListUnfinishedRuns returns the ids of the runs, of every kind and tenant, whose
	// status was not brought up to date, oldest first: with no open job (see
	// UpdateJobResult), and still "running" with at least one job, or still
	// "pending" and created before pendingBefore, with or without jobs.
	ListUnfinishedRuns(ctx context.Context, pendingBefore time.Time) ([]string, error)
	UpdateRunStatus(ctx context.Context, runID, status string) error
	// FinishRun sets the status of a run that is not yet completed, failed or
	// cancelled. Any other run is left untouched, which is not an error.
	FinishRun(ctx context.Context, runID, status string) error
	UpdateRunCounts(ctx context.Context, runID string, completedJobs, failedJobs int) error
	// CreateExecutionGrant records the grant of one execution. A grant lives for
	// one run and is never stretched: when a grant for the execution id already
	// exists the call never changes its created_at, its expiry, its tenant or its
	// device, never widens its scope, and never clears an end set by EndGrant or by expiry. The one
	// exception is a grant of the same device ended by EndGrantAfterFailedSend:
	// it is made valid again with expires_at = min(grant.ExpiresAt, first
	// created_at + grant.MaxLifetime), keeping the first created_at, so repeated
	// failed sends never extend access past MaxLifetime from the first creation.
	// The revival takes grant.Scope and grant.TenantID: the re-send's scope is
	// decided again at its dispatch, so a narrowed permission list reaches it.
	// A live grant of the same device (a re-send while the first send's grant
	// still holds) keeps everything but its scope, which is narrowed to
	// NarrowGrantScope(its scope, grant.Scope): never widened. The grant's Origin is
	// stored when it is first created and kept by every re-create.
	CreateExecutionGrant(ctx context.Context, grant *ExecutionGrant) error
	// LookupGrant returns ErrExecutionGrantNotFound when no grant exists or it
	// has expired, and ErrExecutionGrantConsumed when it has been ended.
	LookupGrant(ctx context.Context, deviceID, executionID string) (*ExecutionGrant, error)
	// EndGrant ends the grant of executionID held by deviceID for good (the run
	// completed, was cancelled, or its device lock lapsed): CreateExecutionGrant
	// never revives it. It never ends another device's grant.
	EndGrant(ctx context.Context, deviceID, executionID string) error
	// EndGrantAfterFailedSend ends a valid grant of executionID held by deviceID
	// because the command of the execution could not be sent; a later
	// CreateExecutionGrant for the re-sent execution may revive it. A grant
	// already ended is left as it is, so this never turns an EndGrant end into a
	// revivable one.
	EndGrantAfterFailedSend(ctx context.Context, deviceID, executionID string) error
}
