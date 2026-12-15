// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package security

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsAccountFormSID(t *testing.T) {
	for sid, want := range map[string]bool{
		"S-1-5-21-1004336348-1177238915-682003330-1001": true,
		"S-1-5-21-1-2-3-1000":                           true,
		"S-1-5-21-1-2-3-4294967295":                     true,
		"S-1-5-21-1-2-3-999":                            false, // built-in RID range
		"S-1-5-21-1-2-3-500":                            false, // built-in Administrator
		"S-1-5-21-1-2-3-512":                            false, // Domain Admins
		"S-1-5-21-1-2-1001":                             false, // too few parts
		"S-1-5-21-1-2-3-4-1001":                         false, // too many parts
		"S-1-5-32-1-2-3-1001":                           false, // not the account authority form
		"S-1-12-1-1-2-3-1001":                           true,  // Entra ID account
		"S-1-12-1-1180372146-1112453215-3297101962-5":   true,  // Entra ID account, any last part
		"S-1-12-1-1-2-3":                                false, // Entra ID form, too few parts
		"S-1-12-2-1-2-3-1001":                           false,
		"S-1-5-21-1-2-3-01001":                          false, // not canonical
		"S-1-5-21-1-2-3-4294967296":                     false, // over 32 bits
		"S-1-5-21-1-2-x-1001":                           false,
		"S-1-5-21-1-2-3-":                               false,
		"S-1-5-21-1-2-3-1001)(A;;FA;;;WD":               false,
		"":                                              false,
	} {
		assert.Equal(t, want, isAccountFormSID(sid), "%q", sid)
	}
}
