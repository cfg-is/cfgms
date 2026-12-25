// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

var localGroups = query("SELECT gid AS group_id, groupname AS name FROM groups", "groups")

var cronTasks = query("SELECT path AS name, command, "+
	"minute || ' ' || hour || ' ' || day_of_month || ' ' || month || ' ' || day_of_week AS schedule, 1 AS enabled "+
	"FROM crontab", "crontab")

var activityFactKinds = []FactKind{
	live("processes", "Running processes.", columns(
		"pid", "process ID",
		"parent_pid", "parent process ID",
		"name", "process name",
		"user_id", "ID of the user that runs it",
		"state", "process state",
		"memory_bytes", "resident memory in bytes",
	), onAll(query("SELECT pid, parent AS parent_pid, name, uid AS user_id, state, "+
		"resident_size AS memory_bytes FROM processes", "processes"))),
	private(live("process_command_lines", "Command lines of running processes.", columns(
		"pid", "process ID",
		"name", "process name",
		"command_line", "command line",
	), onAll(query("SELECT pid, name, cmdline AS command_line FROM processes", "processes")))),
	live("logged_in_users", "Users with a session.", columns(
		"user", "user name",
		"type", "session type",
		"terminal", "terminal or session name",
		"host", "remote host",
		"login_time", "start of the session, in Unix seconds",
	), onAll(query("SELECT user, type, tty AS terminal, host, time AS login_time FROM logged_in_users",
		"logged_in_users"))),
	live("local_users", "Local user accounts.", columns(
		"user_id", "user ID",
		"username", "account name",
		"description", "full name or comment",
		"home_directory", "home directory",
		"shell", "login shell",
	), onAll(query("SELECT uid AS user_id, username, description, directory AS home_directory, shell FROM users", "users"))),
	live("local_groups", "Local groups.", columns(
		"group_id", "group ID",
		"name", "group name",
	), map[string]LiveQuery{
		// The groups table is blocked on linux.
		"darwin":  localGroups,
		"windows": localGroups,
	}),
	private(live("startup_items", "Programs that start with the system or a session.", columns(
		"name", "item name",
		"command", "program that starts",
		"arguments", "arguments of the program",
		"type", "kind of item",
		"status", "enabled or disabled",
		"user", "user the item belongs to",
	), onUnix(query("SELECT name, path AS command, args AS arguments, type, status, username AS user FROM startup_items",
		"startup_items")))),
	private(live("scheduled_tasks", "Scheduled tasks and cron entries.", columns(
		"name", "task name; the source file of a cron entry",
		"command", "command that runs",
		"schedule", "cron schedule, empty on Windows",
		"enabled", "1 when the task is enabled",
	), map[string]LiveQuery{
		"linux":  cronTasks,
		"darwin": cronTasks,
		"windows": query("SELECT name, action AS command, '' AS schedule, enabled FROM scheduled_tasks",
			"scheduled_tasks"),
	})),
}
