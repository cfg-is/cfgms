// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package osquery

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// A question of a workflow run or an agent run (Issue #6542). It is answered as the
// question of a person at POST /api/v1/query is, under the query set that the run names,
// for the devices of the tenant of the run only. No HTTP route carries it.

// RunQuestion is a question that controller code asks for a run. Only controller code that
// starts or carries the run fills it in; none of the fields comes from the input of the
// workflow, except the question and its targets. There is no field for raw SQL: a run asks
// fact kinds only.
type RunQuestion struct {
	RunID      string
	WorkflowID string
	// TenantID is the one tenant of the run: only its own devices are asked, never those of
	// a tenant below it.
	TenantID string
	// QuerySetID names the query set of the question. There is no default.
	QuerySetID string
	Question   Question
	// The targets are either Selector or Devices, never both.
	Selector string
	Devices  []string
}

// RunAsker answers the questions of runs.
type RunAsker interface {
	// AskForRun answers the question of a run. On success release is not nil: the caller
	// calls it when it no longer holds the answer. On an error nothing has to be released.
	// The refusals are told apart with errors.Is and the errors below; a limit is also a
	// *QueryLimitError.
	AskForRun(ctx context.Context, run RunQuestion) (answer *FleetAnswer, release func(), err error)
}

// Refusals of AskForRun.
var (
	ErrInvalidQuestion     = errors.New("the question of the run is not valid")
	ErrTenantNotActive     = errors.New("the tenant of the run does not exist or is not active")
	ErrQuerySetNotAllowed  = errors.New("the query set does not exist or the tenant of the run may not use it")
	ErrKindNotAllowed      = errors.New("the query set does not allow this kind of question")
	ErrQueryLimitReached   = errors.New("too many questions of this workflow in a minute")
	ErrQuestionBusy        = errors.New("too many questions are running on this controller")
	ErrQuestionNotAudited  = errors.New("the audit record of the question could not be stored, so nothing was asked")
	ErrQuestionUnavailable = errors.New("the question cannot be answered on this controller")
)

// QueryLimitError is ErrQueryLimitReached with the time until the workflow can ask again.
type QueryLimitError struct{ Wait time.Duration }

func (e *QueryLimitError) Error() string {
	return fmt.Sprintf("%s; try again in %s", ErrQueryLimitReached, e.Wait.Round(time.Second))
}

// Unwrap lets errors.Is find ErrQueryLimitReached.
func (e *QueryLimitError) Unwrap() error { return ErrQueryLimitReached }
