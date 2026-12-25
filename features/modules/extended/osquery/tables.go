// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import "slices"

// This file is the safe-table review: one entry for every table of the pinned
// osquery release. CheckQuery refuses a table with no entry.
// Private and Minimal decide which tables the shipped query sets hold.
//
// Rules of the review:
//   - Blocked: the table sends a request, needs a path or address the caller
//     chooses, returns secrets or free file content, opens a path that a file of
//     a local user names, reads raw disk or process memory, acts on the device,
//     passes caller text unchecked into another query language or service, or is
//     filled only by event collection, which stays off.
//   - Private: safe, but shows what a person did or keeps, or text in which
//     people put secrets: command lines, script text, URLs that can hold a
//     password. Not in the agent set. processes, launchd and services show
//     command lines too and are not marked, because basic facts need them. A set
//     without the raw query reaches them only through a fact kind, and a fact
//     kind that returns a command line is itself private. commandLineTables names
//     every such table, for the person who builds a set with raw queries.
//   - Minimal: basic facts of a device, in the smallest set of a technician.
//   - NoName: columns that steer what the table reads. They may be visible in
//     a result, but a query that uses the table may not name them.
//   - NoRead: columns that make osquery open a path a local user chooses. It does
//     so only when a query reads one of them, so a query may neither name them nor
//     use a *.
//   - Accepted: steering columns a query may name. Each one only picks rows the
//     table lists anyway, or is an id that the table itself checks.
//
// No safe table contacts an address, or passes on a text, that the caller
// chooses. The operating system may ask the directory of a joined device for the
// name of an account; on Windows osquery does this at every start. A user or
// group number of the query may cause such a lookup too (user_groups, groups and
// the tables that read the home folder of a user). In other tables the system
// resolves the owner of a file or a process, or the name of the device itself:
// system_info, suid_bin, shared_memory, processes, logged_in_users, certificates,
// disk_encryption and ntdomains (the domain controllers Windows knows).
//
// osquery opens files with all rights. On Linux and macOS a link in a home folder
// can lead a safe table to another file, but the table returns only the named
// fields of its own file format. On Windows a path or a link can name another
// machine, so a table that opens a path from the registry of a user or a file in
// the folder of a user is blocked there (reasonUserPath).
//
// A new release needs a new review: tables_test.go compares this file with the
// schema of the pinned release and fails on a table, or on a column that the
// schema marks as steering, that has no entry here. osquery marks not every column
// that steers: look for others in the source (unmarkedSteering in check_test.go).
var tableReviews = map[string]TableReview{
	"account_policy_data":              {Verdict: VerdictSafe},
	"acpi_tables":                      {Verdict: VerdictSafe},
	"ad_config":                        {Verdict: VerdictSafe},
	"ai_agent_skills":                  {Verdict: VerdictSafe, Private: true, NoName: []string{"directory"}},
	"alf":                              {Verdict: VerdictSafe, Minimal: true},
	"alf_exceptions":                   {Verdict: VerdictSafe},
	"alf_explicit_auths":               {Verdict: VerdictSafe},
	"app_schemes":                      {Verdict: VerdictSafe},
	"apparmor_events":                  {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"apparmor_profiles":                {Verdict: VerdictSafe},
	"appcompat_shims":                  {Verdict: VerdictSafe},
	"apps":                             {Verdict: VerdictSafe, Minimal: true, NoName: []string{"path"}},
	"apt_sources":                      {Verdict: VerdictSafe, Private: true},
	"arp_cache":                        {Verdict: VerdictSafe},
	"asl":                              {Verdict: VerdictSafe, Private: true, Accepted: []string{"time", "time_nano_sec", "host", "sender", "facility", "pid", "gid", "uid", "level", "message", "ref_pid", "ref_proc"}},
	"augeas":                           {Verdict: VerdictBlocked, Reason: "returns the content of files or settings that can hold secrets"},
	"authenticode":                     {Verdict: VerdictBlocked, Reason: "the caller chooses a path; on Windows a network path makes the device sign in to another machine"},
	"authorization_mechanisms":         {Verdict: VerdictSafe},
	"authorizations":                   {Verdict: VerdictSafe},
	"authorized_keys":                  {Verdict: VerdictBlocked, Reason: "returns lines of a file that a local user can swap for a link to any file"},
	"autoexec":                         {Verdict: VerdictBlocked, Reason: "reads startup_items and ie_extensions, which are blocked on Windows"},
	"azure_instance_metadata":          {Verdict: VerdictBlocked, Reason: "sends a request off the device"},
	"azure_instance_tags":              {Verdict: VerdictBlocked, Reason: "sends a request off the device"},
	"background_activities_moderator":  {Verdict: VerdictSafe, Private: true},
	"battery":                          {Verdict: VerdictSafe, Minimal: true},
	"bitlocker_info":                   {Verdict: VerdictSafe, Minimal: true},
	"block_devices":                    {Verdict: VerdictSafe, Minimal: true},
	"bpf_process_events":               {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"bpf_socket_events":                {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"browser_plugins":                  {Verdict: VerdictSafe},
	"carbon_black_info":                {Verdict: VerdictSafe},
	"carves":                           {Verdict: VerdictBlocked, Reason: "acts on the device or sends a command to hardware"},
	"certificate_trust_settings":       {Verdict: VerdictSafe},
	"certificates":                     {Verdict: VerdictSafe, NoName: []string{"path"}},
	"chassis_info":                     {Verdict: VerdictSafe, Minimal: true},
	"chocolatey_packages":              {Verdict: VerdictBlocked, Reason: "is always empty here, because a run gets no environment value of the device; an empty answer would look like nothing installed"},
	"chrome_extension_content_scripts": {Verdict: VerdictBlocked, Reason: "returns the content of files or settings that can hold secrets"},
	"chrome_extensions":                {Verdict: VerdictBlocked, Reason: "opens a path that a local user's browser profile names, on Windows also on another machine, and returns the content of the file"},
	"chrome_search_engines":            {Verdict: VerdictBlocked, Reason: "opens a path that a local user's browser profile names, on Windows also on another machine"},
	"connected_displays":               {Verdict: VerdictSafe},
	"connectivity":                     {Verdict: VerdictSafe},
	"cpu_info":                         {Verdict: VerdictSafe, Minimal: true},
	"cpu_time":                         {Verdict: VerdictSafe},
	"cpuid":                            {Verdict: VerdictSafe},
	"crashes":                          {Verdict: VerdictSafe, Private: true},
	"crontab":                          {Verdict: VerdictSafe, Private: true},
	"cups_destinations":                {Verdict: VerdictBlocked, Reason: "its library call can search the network for printers"},
	"cups_jobs":                        {Verdict: VerdictSafe, Private: true},
	"curl":                             {Verdict: VerdictBlocked, Reason: "sends a request off the device"},
	"curl_certificate":                 {Verdict: VerdictBlocked, Reason: "sends a request off the device"},
	"deb_package_files":                {Verdict: VerdictSafe, NoName: []string{"admindir", "package"}},
	"deb_packages":                     {Verdict: VerdictSafe, Minimal: true, NoName: []string{"admindir"}},
	"default_environment":              {Verdict: VerdictBlocked, Reason: "returns secrets, or values that often hold secrets"},
	"device_file":                      {Verdict: VerdictBlocked, Reason: "reads raw disk or process memory"},
	"device_firmware":                  {Verdict: VerdictSafe},
	"device_hash":                      {Verdict: VerdictBlocked, Reason: "reads raw disk or process memory"},
	"device_partitions":                {Verdict: VerdictBlocked, Reason: "reads raw disk or process memory"},
	"deviceguard_status":               {Verdict: VerdictSafe},
	"disk_encryption":                  {Verdict: VerdictSafe, Minimal: true},
	"disk_events":                      {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"disk_info":                        {Verdict: VerdictSafe, Minimal: true},
	"dns_cache":                        {Verdict: VerdictSafe, Private: true},
	"dns_lookup_events":                {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"dns_resolvers":                    {Verdict: VerdictSafe, Minimal: true},
	"docker_container_envs":            {Verdict: VerdictBlocked, Reason: "returns secrets, or values that often hold secrets"},
	"docker_container_fs_changes":      {Verdict: VerdictSafe, Accepted: []string{"id"}},
	"docker_container_labels":          {Verdict: VerdictSafe, Private: true},
	"docker_container_mounts":          {Verdict: VerdictSafe},
	"docker_container_networks":        {Verdict: VerdictSafe},
	"docker_container_ports":           {Verdict: VerdictSafe, Accepted: []string{"id"}},
	"docker_container_processes":       {Verdict: VerdictSafe, Private: true, Accepted: []string{"id"}},
	"docker_container_stats":           {Verdict: VerdictSafe, Accepted: []string{"id"}},
	"docker_containers":                {Verdict: VerdictBlocked, Reason: "returns secrets, or values that often hold secrets"},
	"docker_image_history":             {Verdict: VerdictBlocked, Reason: "returns secrets, or values that often hold secrets"},
	"docker_image_labels":              {Verdict: VerdictSafe, Private: true},
	"docker_image_layers":              {Verdict: VerdictSafe},
	"docker_images":                    {Verdict: VerdictSafe},
	"docker_info":                      {Verdict: VerdictSafe, Private: true},
	"docker_network_labels":            {Verdict: VerdictSafe, Private: true},
	"docker_networks":                  {Verdict: VerdictSafe},
	"docker_version":                   {Verdict: VerdictSafe},
	"docker_volume_labels":             {Verdict: VerdictSafe, Private: true},
	"docker_volumes":                   {Verdict: VerdictSafe},
	"drivers":                          {Verdict: VerdictSafe},
	"ec2_instance_metadata":            {Verdict: VerdictBlocked, Reason: "sends a request off the device"},
	"ec2_instance_tags":                {Verdict: VerdictBlocked, Reason: "sends a request off the device"},
	"es_process_events":                {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"es_process_file_events":           {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"etc_hosts":                        {Verdict: VerdictSafe},
	"etc_protocols":                    {Verdict: VerdictSafe},
	"etc_services":                     {Verdict: VerdictSafe},
	"event_taps":                       {Verdict: VerdictSafe},
	"example":                          {Verdict: VerdictBlocked, Reason: "not a real table on our platforms"},
	"extended_attributes":              {Verdict: VerdictBlocked, Reason: "the caller chooses a path; on Windows a network path makes the device sign in to another machine"},
	"fan_speed_sensors":                {Verdict: VerdictSafe},
	"file":                             {Verdict: VerdictBlocked, Reason: "the caller chooses a path; on Windows a network path makes the device sign in to another machine"},
	"file_events":                      {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"firefox_addons":                   {Verdict: VerdictSafe, Private: true, Accepted: []string{"uid"}},
	"flatpak_packages":                 {Verdict: VerdictSafe},
	"gatekeeper":                       {Verdict: VerdictSafe, Minimal: true},
	"gatekeeper_approved_apps":         {Verdict: VerdictSafe, Private: true},
	"gpu_info":                         {Verdict: VerdictSafe},
	"gpu_metrics":                      {Verdict: VerdictSafe},
	"groups":                           {Verdict: VerdictSafe, Minimal: true},
	"hardware_events":                  {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"hash":                             {Verdict: VerdictBlocked, Reason: "the caller chooses a path; on Windows a network path makes the device sign in to another machine"},
	"homebrew_packages":                {Verdict: VerdictSafe, Minimal: true, NoName: []string{"prefix", "path"}},
	"ibridge_info":                     {Verdict: VerdictSafe},
	"ie_extensions":                    {Verdict: VerdictBlocked, Reason: reasonUserPath},
	"intel_me_info":                    {Verdict: VerdictBlocked, Reason: "acts on the device or sends a command to hardware"},
	"interface_addresses":              {Verdict: VerdictSafe, Minimal: true},
	"interface_details":                {Verdict: VerdictSafe, Minimal: true},
	"interface_ipv6":                   {Verdict: VerdictSafe, Minimal: true},
	"iokit_devicetree":                 {Verdict: VerdictSafe},
	"iokit_registry":                   {Verdict: VerdictSafe},
	"iptables":                         {Verdict: VerdictSafe},
	"jetbrains_plugins":                {Verdict: VerdictSafe},
	"kernel_extensions":                {Verdict: VerdictSafe},
	"kernel_info":                      {Verdict: VerdictSafe, Private: true},
	"kernel_keys":                      {Verdict: VerdictSafe},
	"kernel_modules":                   {Verdict: VerdictSafe},
	"kernel_panics":                    {Verdict: VerdictSafe},
	"keychain_acls":                    {Verdict: VerdictBlocked, Reason: "returns secrets, or values that often hold secrets"},
	"keychain_items":                   {Verdict: VerdictBlocked, Reason: "returns secrets, or values that often hold secrets"},
	"known_hosts":                      {Verdict: VerdictBlocked, Reason: "returns lines of a file that a local user can swap for a link to any file"},
	"kva_speculative_info":             {Verdict: VerdictSafe},
	"last":                             {Verdict: VerdictSafe, Private: true},
	"launchd":                          {Verdict: VerdictSafe, Minimal: true, NoName: []string{"path"}},
	"launchd_overrides":                {Verdict: VerdictSafe},
	"listening_ports":                  {Verdict: VerdictSafe},
	"load_average":                     {Verdict: VerdictSafe},
	"location_services":                {Verdict: VerdictSafe},
	"logged_in_users":                  {Verdict: VerdictSafe, Minimal: true},
	"logical_drives":                   {Verdict: VerdictSafe, Minimal: true},
	"logon_sessions":                   {Verdict: VerdictSafe},
	"lxd_certificates":                 {Verdict: VerdictBlocked, Reason: "caller text goes unchecked into a request to the root-only LXD service"},
	"lxd_cluster":                      {Verdict: VerdictBlocked, Reason: "caller text goes unchecked into a request to the root-only LXD service"},
	"lxd_cluster_members":              {Verdict: VerdictBlocked, Reason: "caller text goes unchecked into a request to the root-only LXD service"},
	"lxd_images":                       {Verdict: VerdictBlocked, Reason: "caller text goes unchecked into a request to the root-only LXD service"},
	"lxd_instance_config":              {Verdict: VerdictBlocked, Reason: "returns secrets, or values that often hold secrets"},
	"lxd_instance_devices":             {Verdict: VerdictBlocked, Reason: "returns secrets, or values that often hold secrets"},
	"lxd_instances":                    {Verdict: VerdictBlocked, Reason: "caller text goes unchecked into a request to the root-only LXD service"},
	"lxd_networks":                     {Verdict: VerdictBlocked, Reason: "caller text goes unchecked into a request to the root-only LXD service"},
	"lxd_storage_pools":                {Verdict: VerdictBlocked, Reason: "caller text goes unchecked into a request to the root-only LXD service"},
	"macports_packages":                {Verdict: VerdictSafe, NoName: []string{"prefix"}},
	"magic":                            {Verdict: VerdictBlocked, Reason: "the caller chooses a path; on Windows a network path makes the device sign in to another machine"},
	"managed_policies":                 {Verdict: VerdictBlocked, Reason: "returns the content of files or settings that can hold secrets"},
	"md_devices":                       {Verdict: VerdictSafe},
	"md_drives":                        {Verdict: VerdictSafe},
	"md_personalities":                 {Verdict: VerdictSafe},
	"mdfind":                           {Verdict: VerdictBlocked, Reason: "returns the content of files or settings that can hold secrets"},
	"mdls":                             {Verdict: VerdictBlocked, Reason: "the caller chooses a path; on Windows a network path makes the device sign in to another machine"},
	"memory_array_mapped_addresses":    {Verdict: VerdictSafe},
	"memory_arrays":                    {Verdict: VerdictSafe},
	"memory_device_mapped_addresses":   {Verdict: VerdictSafe},
	"memory_devices":                   {Verdict: VerdictSafe, Minimal: true},
	"memory_error_info":                {Verdict: VerdictSafe},
	"memory_info":                      {Verdict: VerdictSafe},
	"memory_map":                       {Verdict: VerdictSafe},
	"mounts":                           {Verdict: VerdictSafe, Minimal: true},
	"msr":                              {Verdict: VerdictBlocked, Reason: "acts on the device or sends a command to hardware"},
	"nfs_shares":                       {Verdict: VerdictSafe},
	"npm_packages":                     {Verdict: VerdictSafe, NoName: []string{"directory", "path", "max_depth"}},
	"ntdomains":                        {Verdict: VerdictSafe},
	"ntfs_acl_permissions":             {Verdict: VerdictBlocked, Reason: "the caller chooses a path; on Windows a network path makes the device sign in to another machine"},
	"ntfs_journal_events":              {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"nvram":                            {Verdict: VerdictBlocked, Reason: "returns secrets, or values that often hold secrets"},
	"oem_strings":                      {Verdict: VerdictSafe},
	"office_mru":                       {Verdict: VerdictSafe, Private: true},
	"os_version":                       {Verdict: VerdictSafe, Minimal: true},
	"osquery_events":                   {Verdict: VerdictBlocked, Reason: "describes the query tool, not the device"},
	"osquery_extensions":               {Verdict: VerdictBlocked, Reason: "describes the query tool, not the device"},
	"osquery_flags":                    {Verdict: VerdictBlocked, Reason: "describes the query tool, not the device"},
	"osquery_info":                     {Verdict: VerdictSafe, Minimal: true},
	"osquery_packs":                    {Verdict: VerdictBlocked, Reason: "describes the query tool, not the device"},
	"osquery_registry":                 {Verdict: VerdictBlocked, Reason: "describes the query tool, not the device"},
	"osquery_schedule":                 {Verdict: VerdictBlocked, Reason: "describes the query tool, not the device"},
	"package_bom":                      {Verdict: VerdictBlocked, Reason: "the caller chooses a path; on Windows a network path makes the device sign in to another machine"},
	"package_install_history":          {Verdict: VerdictSafe},
	"package_receipts":                 {Verdict: VerdictSafe, NoName: []string{"path", "package_filename"}},
	"pacman_packages":                  {Verdict: VerdictSafe, NoName: []string{"dbpath"}},
	"password_policy":                  {Verdict: VerdictSafe},
	"patches":                          {Verdict: VerdictSafe, Minimal: true},
	"pci_devices":                      {Verdict: VerdictSafe},
	"physical_disk_performance":        {Verdict: VerdictSafe},
	"pipes":                            {Verdict: VerdictSafe},
	"platform_info":                    {Verdict: VerdictSafe, Minimal: true},
	"plist":                            {Verdict: VerdictBlocked, Reason: "returns the content of files or settings that can hold secrets"},
	"portage_keywords":                 {Verdict: VerdictSafe},
	"portage_packages":                 {Verdict: VerdictSafe},
	"portage_use":                      {Verdict: VerdictSafe},
	"power_sensors":                    {Verdict: VerdictSafe},
	"powershell_events":                {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"preferences":                      {Verdict: VerdictBlocked, Reason: "returns the content of files or settings that can hold secrets"},
	"prefetch":                         {Verdict: VerdictSafe, Private: true, NoName: []string{"path"}},
	"process_envs":                     {Verdict: VerdictBlocked, Reason: "returns secrets, or values that often hold secrets"},
	"process_etw_events":               {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"process_events":                   {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"process_file_events":              {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"process_memory_map":               {Verdict: VerdictSafe},
	"process_namespaces":               {Verdict: VerdictSafe},
	"process_open_files":               {Verdict: VerdictSafe, Private: true},
	"process_open_handles":             {Verdict: VerdictSafe, Private: true, Accepted: []string{"pid"}},
	"process_open_pipes":               {Verdict: VerdictSafe},
	"process_open_sockets":             {Verdict: VerdictSafe, Accepted: []string{"pid"}},
	"processes":                        {Verdict: VerdictSafe},
	"programs":                         {Verdict: VerdictBlocked, Reason: "the DNA of the device holds its installed software, so no query is needed"},
	"prometheus_metrics":               {Verdict: VerdictBlocked, Reason: "sends a request off the device"},
	"python_packages":                  {Verdict: VerdictSafe, NoName: []string{"directory"}},
	"quicklook_cache":                  {Verdict: VerdictSafe, Private: true},
	"recent_files":                     {Verdict: VerdictBlocked, Reason: reasonUserPath},
	"registry":                         {Verdict: VerdictBlocked, Reason: "returns the content of files or settings that can hold secrets"},
	"routes":                           {Verdict: VerdictSafe, Minimal: true, Accepted: []string{"type"}},
	"rpm_package_files":                {Verdict: VerdictSafe},
	"rpm_packages":                     {Verdict: VerdictSafe, Minimal: true},
	"running_apps":                     {Verdict: VerdictSafe, Accepted: []string{"is_active"}},
	"safari_extensions":                {Verdict: VerdictSafe, Private: true},
	"sandboxes":                        {Verdict: VerdictSafe},
	"scheduled_tasks":                  {Verdict: VerdictSafe, Private: true},
	"screenlock":                       {Verdict: VerdictSafe},
	"seccomp_events":                   {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"secureboot":                       {Verdict: VerdictSafe, Minimal: true},
	"secureboot_certificates":          {Verdict: VerdictSafe},
	"security_profile_info":            {Verdict: VerdictSafe},
	"selinux_events":                   {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"selinux_settings":                 {Verdict: VerdictSafe},
	"services":                         {Verdict: VerdictSafe, Minimal: true},
	"shadow":                           {Verdict: VerdictBlocked, Reason: "passes a user name of the query on to the directory server of a joined device"},
	"shared_folders":                   {Verdict: VerdictSafe},
	"shared_memory":                    {Verdict: VerdictSafe},
	"shared_resources":                 {Verdict: VerdictSafe},
	"sharing_preferences":              {Verdict: VerdictSafe},
	"shell_history":                    {Verdict: VerdictBlocked, Reason: "returns secrets, or values that often hold secrets"},
	"shellbags":                        {Verdict: VerdictSafe, Private: true},
	"shimcache":                        {Verdict: VerdictSafe, Private: true},
	"signature":                        {Verdict: VerdictBlocked, Reason: "the caller chooses a path; on Windows a network path makes the device sign in to another machine"},
	"sip_config":                       {Verdict: VerdictSafe, Minimal: true},
	"smbios_tables":                    {Verdict: VerdictSafe},
	"smc_keys":                         {Verdict: VerdictSafe, Accepted: []string{"key"}},
	"snap_packages":                    {Verdict: VerdictSafe},
	"socket_events":                    {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"ssh_configs":                      {Verdict: VerdictBlocked, Reason: "returns lines of a file that a local user can swap for a link to any file"},
	"startup_items":                    {Verdict: VerdictSafe, Private: true},
	"sudoers":                          {Verdict: VerdictSafe},
	"suid_bin":                         {Verdict: VerdictSafe},
	"syslog_events":                    {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"system_controls":                  {Verdict: VerdictBlocked, Reason: "returns kernel secrets that only an administrator may read"},
	"system_extensions":                {Verdict: VerdictSafe},
	"system_info":                      {Verdict: VerdictSafe, Minimal: true},
	"system_profiler":                  {Verdict: VerdictBlocked, Reason: "returns the content of files or settings that can hold secrets"},
	"systemd_units":                    {Verdict: VerdictSafe, Minimal: true},
	"temperature_sensors":              {Verdict: VerdictSafe},
	"time":                             {Verdict: VerdictSafe, Minimal: true},
	"time_machine_backups":             {Verdict: VerdictSafe, Private: true},
	"time_machine_destinations":        {Verdict: VerdictSafe, Private: true},
	"tpm_info":                         {Verdict: VerdictSafe, Minimal: true},
	"ulimit_info":                      {Verdict: VerdictSafe},
	"unified_log":                      {Verdict: VerdictSafe, Private: true, NoName: []string{"predicate", "max_rows"}, Accepted: []string{"timestamp", "storage", "message", "activity", "process", "pid", "sender", "tid", "category", "subsystem", "level"}},
	"uptime":                           {Verdict: VerdictSafe, Minimal: true},
	"usb_devices":                      {Verdict: VerdictSafe},
	"user_events":                      {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"user_groups":                      {Verdict: VerdictSafe},
	"user_interaction_events":          {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"user_ssh_keys":                    {Verdict: VerdictSafe, Private: true, Accepted: []string{"uid"}},
	"userassist":                       {Verdict: VerdictSafe, Private: true},
	"users":                            {Verdict: VerdictSafe, Minimal: true, NoName: []string{"include_remote"}, Accepted: []string{"username"}},
	"video_info":                       {Verdict: VerdictSafe},
	"virtual_memory_info":              {Verdict: VerdictSafe},
	"vscode_extensions":                {Verdict: VerdictSafe, Accepted: []string{"uid"}},
	"wifi_networks":                    {Verdict: VerdictSafe, Private: true, Accepted: []string{"last_connected", "passpoint", "roaming", "auto_login", "disabled"}},
	"wifi_status":                      {Verdict: VerdictSafe, Private: true},
	"wifi_survey":                      {Verdict: VerdictBlocked, Reason: "acts on the device or sends a command to hardware"},
	"winbaseobj":                       {Verdict: VerdictSafe},
	"windows_crashes":                  {Verdict: VerdictBlocked, Reason: "sends a request off the device: it loads debug symbols from a server"},
	"windows_eventlog":                 {Verdict: VerdictBlocked, Reason: "caller text goes into an event query that can name a file on another machine; the log can also hold secrets"},
	"windows_events":                   {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"windows_firewall_rules":           {Verdict: VerdictSafe},
	"windows_optional_features":        {Verdict: VerdictSafe},
	"windows_search":                   {Verdict: VerdictBlocked, Reason: "returns the content of files or settings that can hold secrets"},
	"windows_security_center":          {Verdict: VerdictSafe, Minimal: true, Accepted: []string{"antispyware"}},
	"windows_security_products":        {Verdict: VerdictSafe, Minimal: true},
	"windows_update_history":           {Verdict: VerdictSafe, Minimal: true},
	"wmi_bios_info":                    {Verdict: VerdictSafe},
	"wmi_cli_event_consumers":          {Verdict: VerdictSafe, Private: true},
	"wmi_event_filters":                {Verdict: VerdictSafe},
	"wmi_filter_consumer_binding":      {Verdict: VerdictSafe},
	"wmi_script_event_consumers":       {Verdict: VerdictSafe, Private: true},
	"xprotect_entries":                 {Verdict: VerdictSafe},
	"xprotect_meta":                    {Verdict: VerdictSafe},
	"xprotect_reports":                 {Verdict: VerdictSafe, Private: true},
	"yara_events":                      {Verdict: VerdictBlocked, Reason: "needs event collection, which stays off; the table would be empty"},
	"yara_file":                        {Verdict: VerdictBlocked, Reason: "reads raw disk or process memory"},
	"yara_process":                     {Verdict: VerdictBlocked, Reason: "reads raw disk or process memory"},
	"ycloud_instance_metadata":         {Verdict: VerdictBlocked, Reason: "sends a request off the device"},
	"yum_sources":                      {Verdict: VerdictSafe, Private: true},
}

// reasonDirectory blocks the tables that ask the operating system for the list of
// all accounts, and not for one number.
const reasonDirectory = "without a condition it can ask the directory server of a joined device for every account"

// reasonUserPath blocks the tables that open a path from the home folder or the
// part of the registry that a local user can write.
const reasonUserPath = "opens a path that a local user can choose; on Windows a network path makes the device sign in to another machine"

// platformReviews replaces the entry of a table on one platform. It can only be
// stricter than the general entry.
var platformReviews = map[string]map[string]TableReview{
	"linux": {
		"groups":      {Verdict: VerdictBlocked, Reason: reasonDirectory},
		"user_groups": {Verdict: VerdictBlocked, Reason: reasonDirectory},
	},
	"windows": {
		"ai_agent_skills":   {Verdict: VerdictBlocked, Reason: reasonUserPath},
		"certificates":      {Verdict: VerdictBlocked, Reason: reasonUserPath},
		"firefox_addons":    {Verdict: VerdictBlocked, Reason: reasonUserPath},
		"jetbrains_plugins": {Verdict: VerdictBlocked, Reason: reasonUserPath},
		"npm_packages":      {Verdict: VerdictBlocked, Reason: reasonUserPath},
		// osquery looks for the program file only when a query reads one of these.
		"processes":         {Verdict: VerdictSafe, NoRead: []string{"path", "on_disk"}},
		"python_packages":   {Verdict: VerdictBlocked, Reason: reasonUserPath},
		"startup_items":     {Verdict: VerdictBlocked, Reason: reasonUserPath},
		"user_ssh_keys":     {Verdict: VerdictBlocked, Reason: reasonUserPath},
		"vscode_extensions": {Verdict: VerdictBlocked, Reason: reasonUserPath},
	},
}

// reviewFor returns the review of a table on a platform, and false when nobody
// reviewed the table.
func reviewFor(platform, table string) (TableReview, bool) {
	if review, ok := platformReviews[platform][table]; ok {
		return review, true
	}
	review, ok := tableReviews[table]
	return review, ok
}

// commandLineTables are the safe tables that show command lines or script text and are
// not marked Private: a raw query reads what people put into them, passwords included.
var commandLineTables = []string{
	"launchd",   // program_arguments
	"processes", // cmdline
	"services",  // path holds the arguments of the service too
}

// ShowsCommandLines reports whether a safe table that is not marked Private shows
// command lines or script text.
func ShowsCommandLines(table string) bool { return slices.Contains(commandLineTables, table) }
