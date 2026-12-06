// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package identity

import (
	"crypto/elliptic"
	"errors"
)

// ErrUserKeyCurveUnsupported means the platform key provider can hold a key but
// not one on the curve asked for. It is never returned on this OS.
var ErrUserKeyCurveUnsupported = errors.New("the platform key provider does not support this curve")

// CreatePlatformUserKey returns ErrUserKeyUnsupported.
func CreatePlatformUserKey(_ elliptic.Curve) (*UserKeySigner, error) {
	return nil, ErrUserKeyUnsupported
}
