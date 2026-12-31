// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Package removaljob lets a running steward hand its own removal to a job the
// OS runs detached from the steward service, and is the body of that job.
// Starter is the steward's side; Runner is the job. What is removed is not
// decided here: the caller of Runner gives the removal (Runner.Remove).
//
// Administrators write allow rules from these fixed names:
//
//   - systemd unit: cfgms-agent-removal (/etc/systemd/system/cfgms-agent-removal.service)
//   - launchd label: com.cfgms.agent-removal (/Library/LaunchDaemons/com.cfgms.agent-removal.plist)
//   - Windows scheduled task: \CFGMS-AgentRemoval, at the task root because
//     the removal deletes the \CFGMS task folder; time limit PT2H
//   - subcommand: agent-removal
//   - prefix of the temp file of a unit file or plist: .cfgms-agent-removal-
//   - folder: /opt/cfgms-removal (Linux, macOS),
//     C:\Program Files\CFGMS-Removal (Windows)
//   - files in the folder: cfgms-steward (cfgms-steward.exe), a copy of the
//     steward that the job runs; removal.json, the marker; go; job.lock; and
//     on Windows task.xml
//   - systemd exit status without a restart: 78
//
// The folder is outside everything the removal deletes and only root, or
// SYSTEM and Administrators, can write to it.
package removaljob
