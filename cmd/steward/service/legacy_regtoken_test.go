// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package service

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cfgis/cfgms/features/steward/legacytoken"
)

// legacyTestToken stands in for a registration token in a floor-installed
// service definition. Tests assert it never survives a rewrite.
const legacyTestToken = "tok_floor_8f3a1c"

// floorSystemdUnit reproduces the unit v0.10.5 wrote
// (generateSystemdUnit at tag v0.10.5) for the given child args.
func floorSystemdUnit(childArgs string) string {
	return fmt.Sprintf(`[Unit]
Description=CFGMS Steward
Documentation=https://docs.cfg.is/steward
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=CFGMS_LOG_DIR=/var/log/cfgms
Environment=CFGMS_SECURITY_PROFILE=public-beta
ExecStart=/usr/local/bin/cfgms-launcher run --root /opt/cfgms --child-args "%s"
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=cfgms-steward

[Install]
WantedBy=multi-user.target
`, childArgs)
}

// floorLaunchdPlist reproduces the plist v0.10.5 wrote
// (generateLaunchdPlist at tag v0.10.5) for the given child args.
func floorLaunchdPlist(childArgs string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.cfgms.steward</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/cfgms-launcher</string>
    <string>run</string>
    <string>--root</string>
    <string>/opt/cfgms</string>
    <string>--child-args</string>
    <string>%s</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
`, childArgs)
}

// floorSCMArgv reproduces the SCM arguments v0.10.5 registered
// (buildLauncherServiceArgs at tag v0.10.5) for the given child args.
func floorSCMArgv(childArgs string) []string {
	return []string{"run", "--root", `C:\Program Files\CFGMS`, "--child-args", childArgs}
}

// childArgsCases are the --child-args values the rewrite must handle in every
// service definition format.
var childArgsCases = []struct {
	name    string
	in      string
	want    string
	outcome LegacyTokenOutcome
}{
	{"token only", "--regtoken " + legacyTestToken,
		"--regtoken " + LegacyTokenPlaceholder, LegacyTokenRemoved},
	{"token and controller url", "--regtoken " + legacyTestToken + " --controller-url https://ctrl.example.com:8443",
		"--regtoken " + LegacyTokenPlaceholder + " --controller-url https://ctrl.example.com:8443", LegacyTokenRemoved},
	{"controller url first", "--controller-url https://ctrl.example.com:8443 --regtoken " + legacyTestToken,
		"--controller-url https://ctrl.example.com:8443 --regtoken " + LegacyTokenPlaceholder, LegacyTokenRemoved},
	{"equals form", "--regtoken=" + legacyTestToken + " --controller-url https://ctrl.example.com:8443",
		"--regtoken=" + LegacyTokenPlaceholder + " --controller-url https://ctrl.example.com:8443", LegacyTokenRemoved},
	{"already placeholder", "--regtoken " + LegacyTokenPlaceholder + " --controller-url https://ctrl.example.com:8443",
		"--regtoken " + LegacyTokenPlaceholder + " --controller-url https://ctrl.example.com:8443", LegacyTokenAlreadyRemoved},
	{"already placeholder equals form", "--regtoken=" + LegacyTokenPlaceholder,
		"--regtoken=" + LegacyTokenPlaceholder, LegacyTokenAlreadyRemoved},
	{"current install", "--regtoken-file /etc/cfgms/registration-token --controller-url https://ctrl.example.com:8443",
		"--regtoken-file /etc/cfgms/registration-token --controller-url https://ctrl.example.com:8443", LegacyTokenNone},
	{"empty", "", "", LegacyTokenNone},
	{"flag without value", "--controller-url https://ctrl.example.com:8443 --regtoken",
		"--controller-url https://ctrl.example.com:8443 --regtoken", LegacyTokenUnrecognized},
	{"flag followed by flag", "--regtoken --controller-url https://ctrl.example.com:8443",
		"--regtoken --controller-url https://ctrl.example.com:8443", LegacyTokenUnrecognized},
	{"value starting with one dash", "--regtoken -" + legacyTestToken + " --controller-url https://ctrl.example.com:8443",
		"--regtoken " + LegacyTokenPlaceholder + " --controller-url https://ctrl.example.com:8443", LegacyTokenRemoved},
}

func TestRewriteLegacyChildArgs(t *testing.T) {
	for _, tc := range childArgsCases {
		t.Run(tc.name, func(t *testing.T) {
			got, outcome := legacytoken.RewriteChildArgs(tc.in)
			assert.Equal(t, tc.outcome, outcome)
			assert.Equal(t, tc.want, got)
			assert.NotContains(t, got, legacyTestToken)
		})
	}
}

func TestRewriteSystemdUnitLegacyToken(t *testing.T) {
	for _, tc := range childArgsCases {
		t.Run(tc.name, func(t *testing.T) {
			got, outcome := rewriteSystemdUnitLegacyToken(floorSystemdUnit(tc.in))
			assert.Equal(t, tc.outcome, outcome)
			assert.Equal(t, floorSystemdUnit(tc.want), got, "only the token value may change")
			assert.NotContains(t, got, legacyTestToken)
		})
	}
}

func TestRewriteSystemdUnitLegacyToken_Unrecognized(t *testing.T) {
	for name, unit := range map[string]string{
		"token outside child args": strings.Replace(floorSystemdUnit("--regtoken-file /p"),
			"Restart=always", "Environment=X=--regtoken "+legacyTestToken+"\nRestart=always", 1),
		"no child args": strings.Replace(floorSystemdUnit(""),
			`--child-args ""`, "--regtoken "+legacyTestToken, 1),
		"escaped value": floorSystemdUnit(`--regtoken ` + legacyTestToken + ` --controller-url a\x20b`),
		"second ExecStart": floorSystemdUnit("--regtoken-file /p") +
			"ExecStart=/usr/local/bin/cfgms-launcher run --child-args \"--regtoken " + legacyTestToken + "\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, outcome := rewriteSystemdUnitLegacyToken(unit)
			assert.Equal(t, LegacyTokenUnrecognized, outcome)
			assert.Equal(t, unit, got, "an unrecognized unit is returned unchanged")
		})
	}
}

func TestRewriteLaunchdPlistLegacyToken(t *testing.T) {
	for _, tc := range childArgsCases {
		t.Run(tc.name, func(t *testing.T) {
			got, outcome := rewriteLaunchdPlistLegacyToken(floorLaunchdPlist(tc.in))
			assert.Equal(t, tc.outcome, outcome)
			assert.Equal(t, floorLaunchdPlist(tc.want), got, "only the token value may change")
			assert.NotContains(t, got, legacyTestToken)
		})
	}
}

func TestRewriteLaunchdPlistLegacyToken_Unrecognized(t *testing.T) {
	for name, plist := range map[string]string{
		"token outside child args": strings.Replace(floorLaunchdPlist("--regtoken-file /p"),
			"<key>RunAtLoad</key>", "<string>--regtoken</string><string>"+legacyTestToken+"</string><key>RunAtLoad</key>", 1),
		"no child args element": strings.Replace(floorLaunchdPlist("--regtoken "+legacyTestToken),
			"<string>--child-args</string>", "", 1),
		"child args value not a string": strings.Replace(floorLaunchdPlist("--regtoken "+legacyTestToken),
			"<string>--child-args</string>", "<string>--child-args</string><key>x</key>", 1),
	} {
		t.Run(name, func(t *testing.T) {
			got, outcome := rewriteLaunchdPlistLegacyToken(plist)
			assert.Equal(t, LegacyTokenUnrecognized, outcome)
			assert.Equal(t, plist, got, "an unrecognized plist is returned unchanged")
		})
	}
}

func TestRewriteLauncherArgvLegacyToken(t *testing.T) {
	for _, tc := range childArgsCases {
		t.Run(tc.name, func(t *testing.T) {
			got, outcome := legacytoken.RewriteLauncherArgv(floorSCMArgv(tc.in))
			assert.Equal(t, tc.outcome, outcome)
			assert.Equal(t, floorSCMArgv(tc.want), got, "only the token value may change")
			assert.NotContains(t, strings.Join(got, " "), legacyTestToken)
		})
	}
}
