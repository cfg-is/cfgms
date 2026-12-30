// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux || darwin

package service

import (
	"errors"
	"io/fs"
	"os"
)

// readDefinitionFile sets Installed and ControllerURL from the unit file or plist
// at path. childArgsSpan locates the --child-args value in its text. A service is
// installed when the file exists.
func (s *ServiceStatus) readDefinitionFile(path string, childArgsSpan func(string) (start, end int, ok bool)) {
	_, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		s.InstalledErr, s.ControllerURLErr = err, err
		return
	}
	s.Installed = true

	content, _, err := readDefinitionFile(path)
	if err != nil {
		s.ControllerURLErr = err
		return
	}
	start, end, ok := childArgsSpan(content)
	if !ok {
		s.ControllerURLErr = errDefinitionForm
		return
	}
	s.ControllerURL = controllerURLFromChildArgs(content[start:end])
}
