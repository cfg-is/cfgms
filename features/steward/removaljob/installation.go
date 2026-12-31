// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"context"
	"errors"
	"fmt"

	"github.com/cfgis/cfgms/pkg/logging"
)

// installedAgainReason is that of the report of a job that found a new
// installation before the controller had an outcome.
const installedAgainReason = "a steward was installed again on the device, nothing more is removed"

var (
	// errEnrolledAgain means that the identity on the device is not the one of
	// the removal.
	errEnrolledAgain = errors.New("removaljob: the device was enrolled again, nothing more is removed")
	// errInstalledAgain means that a steward service is installed although the
	// one of the removal is gone.
	errInstalledAgain = errors.New("removaljob: a steward is installed again, nothing more is removed")
)

// installation is what every stage asks: does the device still carry the
// installation of m? err is errEnrolledAgain, errInstalledAgain, or says that
// the state of the service was not read. listed says that a steward service is
// installed. A service seen to be absent is recorded at once.
//
// Within a run only a service that was seen to be absent can come back as a new
// one: Windows may list an uninstalled service for a while.
func (r *Runner) installation(m *Marker) (listed bool, err error) {
	if r.enrolledAgain(*m) {
		return false, errEnrolledAgain
	}
	listed, err = r.ServiceInstalled()
	switch {
	case err != nil:
		return false, fmt.Errorf("find out whether the steward is installed: %w", err)
	case !listed:
		m.noService = true
		r.serviceRemoved(m)
	case m.noService:
		logger(r.Log).Warn(errInstalledAgain.Error())
		return true, errInstalledAgain
	}
	return listed, nil
}

// replaced reports whether err says that the installation is another one.
func replaced(err error) bool {
	return errors.Is(err, errEnrolledAgain) || errors.Is(err, errInstalledAgain)
}

// stillThere is installation for a stage that goes on when the state of the
// service cannot be read.
func (r *Runner) stillThere(m *Marker) error {
	if _, err := r.installation(m); replaced(err) {
		return err
	}
	return nil
}

// leave ends a job whose installation is another one (why, see replaced). The
// identity stays. A new installation is reported, unless the controller has an
// outcome already; a new identity cannot sign for the old one.
func (r *Runner) leave(ctx context.Context, m *Marker, why error) error {
	if errors.Is(why, errEnrolledAgain) || m.Reported || m.RetryReported {
		return r.cleanUp(ctx, StateFailed)
	}
	return r.fail(ctx, m, installedAgainReason, m.Left)
}

// enrolledAgain reports, with a log line, whether the identity on the device is
// another steward's than the one of m.
func (r *Runner) enrolledAgain(m Marker) bool {
	id, err := r.StewardID(m.CertStoreDir)
	if err != nil {
		logger(r.Log).Warn("removaljob: the stored identity was not read",
			"error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	if id == "" || id == m.StewardID {
		return false
	}
	logger(r.Log).Warn(errEnrolledAgain.Error(),
		"steward_id", logging.SanitizeLogValue(id), "removed_steward_id", logging.SanitizeLogValue(m.StewardID))
	return true
}
