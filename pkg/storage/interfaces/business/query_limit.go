// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package business

import (
	"errors"
	"fmt"
)

// The limit of a role is the number of fleet questions one holder may ask in a
// minute (Role.query_limit). Stores keep it in the role, so a stored or returned
// role never has the limit 0.
const (
	// DefaultQueryLimit is the limit of a role that names none, and of every
	// shipped role for a person.
	DefaultQueryLimit int32 = 60
	// AgentQueryLimit is the limit of the shipped role for agent accounts.
	AgentQueryLimit int32 = 600
	// MaxQueryLimit is the highest limit a role may have.
	MaxQueryLimit int32 = 6000
)

// ErrRoleQueryLimitChanged says that the role does not have the limit the change
// was made from; nothing was written.
var ErrRoleQueryLimitChanged = errors.New("query limit of the role was changed by someone else")

// ValidQueryLimit reports whether limit can be the stored limit of a role.
func ValidQueryLimit(limit int32) bool { return limit >= 1 && limit <= MaxQueryLimit }

// CheckNamedQueryLimit is the check of the limit of a role that is written whole:
// 0, which names none, or a valid limit.
func CheckNamedQueryLimit(limit int32) error {
	if limit != 0 && !ValidQueryLimit(limit) {
		return fmt.Errorf("query limit %d is not between 1 and %d", limit, MaxQueryLimit)
	}
	return nil
}
