// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestControllerURLFromChildArgs(t *testing.T) {
	const url = "https://ctrl.example.com:8443"
	for childArgs, want := range map[string]string{
		"":                   "",
		"--regtoken-file /p": "",
		"--regtoken-file /p --controller-url " + url:         url,
		"--controller-url=" + url + " --regtoken T":          url,
		"--controller-url https://a --controller-url " + url: url,
		"--regtoken-file /p --controller-url":                "",
		"--controller-urls " + url:                           "",
	} {
		assert.Equal(t, want, controllerURLFromChildArgs(childArgs), "%q", childArgs)
	}
}
