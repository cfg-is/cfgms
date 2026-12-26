// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package health

import (
	"net"
	"strings"
	"testing"

	notifif "github.com/cfgis/cfgms/pkg/notification/interfaces"
	_ "github.com/cfgis/cfgms/pkg/notification/providers/smtp" // registers the "smtp" notification provider
	"github.com/cfgis/cfgms/pkg/testutil/logcapture"
)

const (
	alertTestUser      = "alert-relay-user"
	alertTestPassword  = "alert-relay-SECRET-MARKER"
	alertTestRecipient = "oncall@acme-corp.example"
)

// closedLocalPort returns a loopback TCP port that nothing listens on.
func closedLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	return port
}

func unreachableSMTPConfig(t *testing.T, useTLS bool) SMTPConfig {
	t.Helper()
	return SMTPConfig{
		Host:     "127.0.0.1",
		Port:     closedLocalPort(t),
		Username: alertTestUser,
		Password: alertTestPassword,
		From:     "cfgms@acme-corp.example",
		To:       []string{alertTestRecipient},
		UseTLS:   useTLS,
	}
}

func assertNoAlertSecrets(t *testing.T, where, text string) {
	t.Helper()
	for _, s := range []string{alertTestPassword, alertTestRecipient, alertTestUser} {
		if strings.Contains(text, s) {
			t.Fatalf("%s %q contains %q", where, text, s)
		}
	}
}

func TestSendEmailNotificationNotConfigured(t *testing.T) {
	m := NewAlertManager(DefaultThresholds(), SMTPConfig{})
	threshold := Threshold{MetricName: "cpu_percent", Value: 90, Operator: ">", Severity: SeverityCritical}
	if err := m.sendEmailNotification("cpu_percent", MetricTypeSystem, threshold, 95); err != nil {
		t.Fatalf("sendEmailNotification with no host = %v, want nil", err)
	}
}

func TestAlertEmailProviderConfigIsAcceptedByProvider(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		cfg := unreachableSMTPConfig(t, useTLS)
		m := NewAlertManager(nil, cfg)
		pcfg := m.alertEmailProviderConfig()

		wantSecurity := "starttls"
		if useTLS {
			wantSecurity = "implicit_tls"
		}
		if pcfg["security"] != wantSecurity {
			t.Fatalf("UseTLS=%v: security = %v, want %s", useTLS, pcfg["security"], wantSecurity)
		}
		if pcfg["port"] != cfg.Port {
			t.Fatalf("UseTLS=%v: port = %v, want %d", useTLS, pcfg["port"], cfg.Port)
		}
		if _, err := notifif.CreateNotifierFromConfig("smtp", pcfg); err != nil {
			t.Fatalf("UseTLS=%v: provider rejected the alert email config: %v", useTLS, err)
		}
	}

	// Port 0 and empty credentials are left to the provider's defaults.
	m := NewAlertManager(nil, SMTPConfig{Host: "smtp.acme-corp.example", From: "cfgms@acme-corp.example"})
	pcfg := m.alertEmailProviderConfig()
	for _, key := range []string{"port", "username", "password"} {
		if _, ok := pcfg[key]; ok {
			t.Fatalf("config carries %q for an unset value: %v", key, pcfg)
		}
	}
	if _, err := notifif.CreateNotifierFromConfig("smtp", pcfg); err != nil {
		t.Fatalf("provider rejected the minimal alert email config: %v", err)
	}
}

func TestSendEmailNotificationUnreachableServer(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		m := NewAlertManager(nil, unreachableSMTPConfig(t, useTLS))
		threshold := Threshold{MetricName: "cpu_percent", Value: 90, Operator: ">", Severity: SeverityCritical}

		err := m.sendEmailNotification("cpu_percent", MetricTypeSystem, threshold, 95)
		if err == nil {
			t.Fatalf("UseTLS=%v: sendEmailNotification to a closed port = nil, want an error", useTLS)
		}
		assertNoAlertSecrets(t, "error", err.Error())
	}
}

func TestEvaluateMetricsLogsAlertEmailFailureWithoutSecrets(t *testing.T) {
	readLogs := logcapture.Start(t, "controller.health")
	thresholds := []Threshold{{MetricName: "cpu_percent", Value: 50, Operator: ">", Severity: SeverityCritical}}
	m := NewAlertManager(thresholds, unreachableSMTPConfig(t, false))

	if err := m.EvaluateMetrics(&ControllerMetrics{System: &SystemMetrics{CPUPercent: 95}}); err != nil {
		t.Fatalf("EvaluateMetrics: %v", err)
	}
	if got := len(m.GetActiveAlerts()); got != 1 {
		t.Fatalf("active alerts = %d, want 1", got)
	}

	logged := logcapture.With(readLogs(), "WARN", "Failed to send alert email")
	if len(logged) != 1 {
		t.Fatalf("logged %d %q warnings, want 1", len(logged), "Failed to send alert email")
	}
	errText, _ := logged[0].Fields["error"].(string)
	if errText == "" {
		t.Fatalf("warning fields = %v, want a non-empty error field", logged[0].Fields)
	}
	assertNoAlertSecrets(t, "logged error", errText)
}
