// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Package detachedjob holds the OS mechanics of a job that the OS runs
// detached from the steward service, as root or SYSTEM, now and at every boot
// while it is registered: a systemd unit on Linux, a LaunchDaemon on macOS and
// a scheduled task on Windows. A Job names the program; its methods, defined
// per OS in job_<os>.go, register, start and unregister it through fixed
// paths and fixed argument lists, without a shell. The package also holds the
// checks a caller makes before it registers a program that runs with those
// rights: the path rules for the executable and the rule that no other account
// can write it or the directories above it.
//
// It decides nothing about when a job runs: locks, state files and the order
// of the checks belong to the caller (features/steward/launcherupdate).
//
// The launcher binary links this package through launcherupdate, so it imports
// only the standard library and golang.org/x/sys, and on Windows
// github.com/go-ole/go-ole, through which it reads a task's state from Task
// Scheduler.
package detachedjob
