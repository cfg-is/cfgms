// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import "slices"

// This file is the safe-table review: one entry for every table of the pinned
// osquery release. CheckQuery refuses a table with no entry.
// Private and Minimal decide which tables the shipped query sets hold.
//
// The verdicts, from the strictest to the most open:
//   - Closed: every query over it is refused. It says nothing about the device
//     here (event tables, which need event collection; tables about the query
//     tool, except osquery_info; tables that lack their input here; example, which
//     is no real table), or it sends a request to a place or with text that the
//     asker chooses, or it makes the device write files or run code.
//     On Windows a path that the asker chooses can be a network path, so a table
//     that takes one is closed there.
//   - Risky: refused unless a person opened the table for the query set. The
//     reason names the risk for the person who decides. The table
//     returns secrets or free file content, reads a path the asker chooses (on
//     Linux and macOS), reads raw disk or process memory, acts on the device,
//     asks the LXD service, the metadata address of a cloud provider or a
//     directory for all accounts, can search the network for printers, or opens a
//     path that a browser profile or, on Windows, any file or setting of a local
//     user names.
//   - Safe: a query set may hold the table.
//
// What a safe entry also says:
//   - Private: it shows what a person did or keeps, or text in which people put
//     secrets: command lines, script text, URLs that can hold a password. Not in
//     the agent set. processes, launchd and services show command lines too and
//     are not marked, because basic facts need them. A set without the raw query
//     reaches them only through a fact kind, and a fact kind that returns a
//     command line is itself private. commandLineTables names every such table,
//     for the person who builds a set with raw queries.
//   - Minimal: basic facts of a device, in the smallest set of a technician.
//
// The columns and marks of safe and risky entries:
//   - NoName: columns that steer what the table reads. They may be visible in
//     a result, but a query that uses the table may not name them.
//   - NoRead: columns that make osquery open a path a local user chooses. It does
//     so only when a query reads one of them, so a query may neither name them nor
//     use a *.
//   - Number: columns that hold a number and that osquery uses as text. A
//     query may name them only at the places that check_numbers.go lists.
//   - Paths: on Linux and macOS osquery reads the text after LIKE on the path
//     column as a file pattern, in which the system expands ~ and {. The query
//     check limits every LIKE and GLOB of a query over such a table. = and IN
//     take the path as it is, but extended_attributes on macOS also reads a
//     directory that exists as the start of a pattern.
//   - Opens: osquery opens the path after = and IN, or a file that a YARA rule
//     includes, without a look at the kind of file. To open some device files acts
//     on the device: a watchdog can restart it. A query over such a table may not
//     name a file in a folder dev or proc, except a disk in the tables that read
//     disks.
//   - Accepted: steering columns a query may name. In a safe table each one only
//     picks rows the table lists anyway, or is an id that is checked: by the
//     table itself, or by the query check when it is a Number column.
//     In a risky table the reason of the table covers what they do.
//
// No safe table lets text of the asker choose a place on the network that the
// device contacts. A path that the asker chooses in a risky table can lead to a
// network folder that the device mounts by itself (automount); that is one of
// the reasons why these tables are risky. The operating system may ask the directory of a
// joined device for the name of an account; on Windows osquery does this at every
// start. A user or group number of the query may cause such a lookup too
// (user_groups, groups and the tables that read the home folder of a user). In
// other tables the system resolves the owner of a file or a process, or the name
// of the device itself: system_info, suid_bin, shared_memory, processes,
// logged_in_users, certificates, disk_encryption and ntdomains (the domain
// controllers Windows knows).
//
// osquery opens files with all rights. On Linux and macOS a link in a home folder
// can lead a safe table to another file, but the table returns only the named
// fields of its own file format. On Windows a path or a link can name another
// machine, so a table that opens a path from the registry of a user or a file in
// the folder of a user is risky there (reasonUserPath).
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
	"apparmor_events":                  {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"apparmor_profiles":                {Verdict: VerdictSafe},
	"appcompat_shims":                  {Verdict: VerdictSafe},
	"apps":                             {Verdict: VerdictSafe, Minimal: true, NoName: []string{"path"}},
	"apt_sources":                      {Verdict: VerdictSafe, Private: true},
	"arp_cache":                        {Verdict: VerdictSafe},
	"asl":                              {Verdict: VerdictSafe, Private: true, Accepted: []string{"time", "time_nano_sec", "host", "sender", "facility", "pid", "gid", "uid", "level", "message", "ref_pid", "ref_proc"}},
	"augeas":                           {Verdict: VerdictRisky, Reason: "returns the content of configuration files, which can hold secrets", Accepted: []string{"path", "node"}},
	"authenticode":                     {Verdict: VerdictClosed, Reason: reasonNetworkPath},
	"authorization_mechanisms":         {Verdict: VerdictSafe},
	"authorizations":                   {Verdict: VerdictSafe},
	"authorized_keys":                  {Verdict: VerdictRisky, Reason: reasonLinkedFile, Accepted: []string{"uid"}},
	"autoexec":                         {Verdict: VerdictRisky, Reason: "reads startup_items and ie_extensions, which are risky on Windows"},
	"azure_instance_metadata":          {Verdict: VerdictRisky, Reason: reasonMetadata},
	"azure_instance_tags":              {Verdict: VerdictRisky, Reason: reasonMetadata},
	"background_activities_moderator":  {Verdict: VerdictSafe, Private: true},
	"battery":                          {Verdict: VerdictSafe, Minimal: true},
	"bitlocker_info":                   {Verdict: VerdictSafe, Minimal: true},
	"block_devices":                    {Verdict: VerdictSafe, Minimal: true},
	"bpf_process_events":               {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"bpf_socket_events":                {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"browser_plugins":                  {Verdict: VerdictSafe},
	"carbon_black_info":                {Verdict: VerdictSafe},
	"carves":                           {Verdict: VerdictClosed, Reason: "writes copies of files on the device"},
	"certificate_trust_settings":       {Verdict: VerdictSafe},
	"certificates":                     {Verdict: VerdictSafe, NoName: []string{"path"}},
	"chassis_info":                     {Verdict: VerdictSafe, Minimal: true},
	"chocolatey_packages":              {Verdict: VerdictClosed, Reason: "is always empty here, because a run gets no environment value of the device; an empty answer would look like nothing installed"},
	"chrome_extension_content_scripts": {Verdict: VerdictRisky, Reason: "opens a path that a local user's browser profile names, on Windows also on another machine, and returns the content of the file"},
	"chrome_extensions":                {Verdict: VerdictRisky, Reason: "opens a path that a local user's browser profile names, on Windows also on another machine, and returns the content of the file", Accepted: []string{"key", "manifest_json", "optional_permissions_json", "permissions_json"}},
	"chrome_search_engines":            {Verdict: VerdictRisky, Reason: "opens a path that a local user's browser profile names, on Windows also on another machine"},
	"connected_displays":               {Verdict: VerdictSafe},
	"connectivity":                     {Verdict: VerdictSafe},
	"cpu_info":                         {Verdict: VerdictSafe, Minimal: true},
	"cpu_time":                         {Verdict: VerdictSafe},
	"cpuid":                            {Verdict: VerdictSafe},
	"crashes":                          {Verdict: VerdictSafe, Private: true},
	"crontab":                          {Verdict: VerdictSafe, Private: true},
	"cups_destinations":                {Verdict: VerdictRisky, Reason: "its library call can search the network for printers"},
	"cups_jobs":                        {Verdict: VerdictSafe, Private: true},
	"curl":                             {Verdict: VerdictClosed, Reason: "sends a request to a place that the asker chooses"},
	"curl_certificate":                 {Verdict: VerdictClosed, Reason: "sends a request to a place that the asker chooses"},
	"deb_package_files":                {Verdict: VerdictSafe, NoName: []string{"admindir", "package"}},
	"deb_packages":                     {Verdict: VerdictSafe, Minimal: true, NoName: []string{"admindir"}},
	"default_environment":              {Verdict: VerdictRisky, Reason: reasonEnvironment},
	"device_file":                      {Verdict: VerdictRisky, Reason: "reads the raw disk or disk image that the query names" + reasonMounted, Accepted: []string{"device", "partition", "path"}, Opens: opensDisk},
	"device_firmware":                  {Verdict: VerdictSafe},
	"device_hash":                      {Verdict: VerdictRisky, Reason: "reads the raw disk or disk image that the query names" + reasonMounted, Accepted: []string{"device", "partition", "inode"}, Opens: opensDisk},
	"device_partitions":                {Verdict: VerdictRisky, Reason: "reads the raw disk or disk image that the query names" + reasonMounted, Accepted: []string{"device"}, Opens: opensDisk},
	"deviceguard_status":               {Verdict: VerdictSafe},
	"disk_encryption":                  {Verdict: VerdictSafe, Minimal: true},
	"disk_events":                      {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"disk_info":                        {Verdict: VerdictSafe, Minimal: true},
	"dns_cache":                        {Verdict: VerdictSafe, Private: true},
	"dns_lookup_events":                {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"dns_resolvers":                    {Verdict: VerdictSafe, Minimal: true},
	"docker_container_envs":            {Verdict: VerdictRisky, Reason: reasonEnvironment},
	"docker_container_fs_changes":      {Verdict: VerdictSafe, Accepted: []string{"id"}},
	"docker_container_labels":          {Verdict: VerdictSafe, Private: true},
	"docker_container_mounts":          {Verdict: VerdictSafe},
	"docker_container_networks":        {Verdict: VerdictSafe},
	"docker_container_ports":           {Verdict: VerdictSafe, Accepted: []string{"id"}},
	"docker_container_processes":       {Verdict: VerdictSafe, Private: true, Accepted: []string{"id"}},
	"docker_container_stats":           {Verdict: VerdictSafe, Accepted: []string{"id"}},
	"docker_containers":                {Verdict: VerdictRisky, Reason: "returns the environment values of containers, which often hold secrets"},
	"docker_image_history":             {Verdict: VerdictRisky, Reason: "returns the commands that built an image, which often hold secrets"},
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
	"ec2_instance_metadata":            {Verdict: VerdictRisky, Reason: reasonMetadata},
	"ec2_instance_tags":                {Verdict: VerdictRisky, Reason: reasonMetadata},
	"es_process_events":                {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"es_process_file_events":           {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"etc_hosts":                        {Verdict: VerdictSafe},
	"etc_protocols":                    {Verdict: VerdictSafe},
	"etc_services":                     {Verdict: VerdictSafe},
	"event_taps":                       {Verdict: VerdictSafe},
	"example":                          {Verdict: VerdictClosed, Reason: "not a real table on our platforms"},
	"extended_attributes":              {Verdict: VerdictRisky, Reason: "reads the extended attributes of any file the query names" + reasonMounted, Accepted: []string{"path", "directory"}, Paths: true},
	"fan_speed_sensors":                {Verdict: VerdictSafe},
	"file":                             {Verdict: VerdictRisky, Reason: "shows the facts of any file or folder the query names" + reasonMounted, Accepted: []string{"path", "directory"}, Paths: true},
	"file_events":                      {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"firefox_addons":                   {Verdict: VerdictSafe, Private: true, Accepted: []string{"uid"}},
	"flatpak_packages":                 {Verdict: VerdictSafe},
	"gatekeeper":                       {Verdict: VerdictSafe, Minimal: true},
	"gatekeeper_approved_apps":         {Verdict: VerdictSafe, Private: true},
	"gpu_info":                         {Verdict: VerdictSafe},
	"gpu_metrics":                      {Verdict: VerdictSafe},
	"groups":                           {Verdict: VerdictSafe, Minimal: true},
	"hardware_events":                  {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"hash":                             {Verdict: VerdictRisky, Reason: "returns the hash of any file the query names" + reasonMounted, Accepted: []string{"path", "directory"}, Paths: true},
	"homebrew_packages":                {Verdict: VerdictSafe, Minimal: true, NoName: []string{"prefix", "path"}},
	"ibridge_info":                     {Verdict: VerdictSafe},
	"ie_extensions":                    {Verdict: VerdictRisky, Reason: reasonUserPath},
	"intel_me_info":                    {Verdict: VerdictRisky, Reason: reasonHardware},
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
	"keychain_acls":                    {Verdict: VerdictRisky, Reason: reasonKeychain},
	"keychain_items":                   {Verdict: VerdictRisky, Reason: "returns names and details of stored keys and passwords, from any keychain file the query names" + reasonMounted, Accepted: []string{"path"}},
	"known_hosts":                      {Verdict: VerdictRisky, Reason: reasonLinkedFile},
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
	"lxd_certificates":                 {Verdict: VerdictRisky, Reason: reasonLXD},
	"lxd_cluster":                      {Verdict: VerdictRisky, Reason: reasonLXD},
	"lxd_cluster_members":              {Verdict: VerdictRisky, Reason: reasonLXD},
	"lxd_images":                       {Verdict: VerdictRisky, Reason: reasonLXD, NoName: []string{"id"}},
	"lxd_instance_config":              {Verdict: VerdictClosed, Reason: reasonLXDRequest},
	"lxd_instance_devices":             {Verdict: VerdictClosed, Reason: reasonLXDRequest},
	"lxd_instances":                    {Verdict: VerdictRisky, Reason: reasonLXD, NoName: []string{"name"}},
	"lxd_networks":                     {Verdict: VerdictRisky, Reason: reasonLXD},
	"lxd_storage_pools":                {Verdict: VerdictRisky, Reason: reasonLXD},
	"macports_packages":                {Verdict: VerdictSafe, NoName: []string{"prefix"}},
	"magic":                            {Verdict: VerdictRisky, Reason: "reads any file the query names" + reasonMounted, Accepted: []string{"path", "magic_db_files"}, Opens: opensFile},
	"managed_policies":                 {Verdict: VerdictRisky, Reason: "returns managed settings, which can hold secrets"},
	"md_devices":                       {Verdict: VerdictSafe},
	"md_drives":                        {Verdict: VerdictSafe},
	"md_personalities":                 {Verdict: VerdictSafe},
	"mdfind":                           {Verdict: VerdictClosed, Reason: reasonSearch},
	"mdls":                             {Verdict: VerdictRisky, Reason: "shows the metadata of any file the query names" + reasonMounted, Accepted: []string{"path", "valuetype"}, Paths: true},
	"memory_array_mapped_addresses":    {Verdict: VerdictSafe},
	"memory_arrays":                    {Verdict: VerdictSafe},
	"memory_device_mapped_addresses":   {Verdict: VerdictSafe},
	"memory_devices":                   {Verdict: VerdictSafe, Minimal: true},
	"memory_error_info":                {Verdict: VerdictSafe},
	"memory_info":                      {Verdict: VerdictSafe},
	"memory_map":                       {Verdict: VerdictSafe},
	"mounts":                           {Verdict: VerdictSafe, Minimal: true},
	"msr":                              {Verdict: VerdictRisky, Reason: reasonHardware},
	"nfs_shares":                       {Verdict: VerdictSafe},
	"npm_packages":                     {Verdict: VerdictSafe, NoName: []string{"directory", "path", "max_depth"}},
	"ntdomains":                        {Verdict: VerdictSafe},
	"ntfs_acl_permissions":             {Verdict: VerdictClosed, Reason: reasonNetworkPath},
	"ntfs_journal_events":              {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"nvram":                            {Verdict: VerdictRisky, Reason: "returns firmware settings, which can hold secrets", Accepted: []string{"name"}},
	"oem_strings":                      {Verdict: VerdictSafe},
	"office_mru":                       {Verdict: VerdictSafe, Private: true},
	"os_version":                       {Verdict: VerdictSafe, Minimal: true},
	"osquery_events":                   {Verdict: VerdictClosed, Reason: "describes the query tool, not the device"},
	"osquery_extensions":               {Verdict: VerdictClosed, Reason: "describes the query tool, not the device"},
	"osquery_flags":                    {Verdict: VerdictClosed, Reason: "describes the query tool, not the device"},
	"osquery_info":                     {Verdict: VerdictSafe, Minimal: true},
	"osquery_packs":                    {Verdict: VerdictClosed, Reason: "describes the query tool, not the device"},
	"osquery_registry":                 {Verdict: VerdictClosed, Reason: "describes the query tool, not the device"},
	"osquery_schedule":                 {Verdict: VerdictClosed, Reason: "describes the query tool, not the device"},
	"package_bom":                      {Verdict: VerdictRisky, Reason: "reads any package list file the query names" + reasonMounted, Accepted: []string{"path"}},
	"package_install_history":          {Verdict: VerdictSafe},
	"package_receipts":                 {Verdict: VerdictSafe, NoName: []string{"path", "package_filename"}},
	"pacman_packages":                  {Verdict: VerdictSafe, NoName: []string{"dbpath"}},
	"password_policy":                  {Verdict: VerdictSafe},
	"patches":                          {Verdict: VerdictSafe, Minimal: true},
	"pci_devices":                      {Verdict: VerdictSafe},
	"physical_disk_performance":        {Verdict: VerdictSafe},
	"pipes":                            {Verdict: VerdictSafe},
	"platform_info":                    {Verdict: VerdictSafe, Minimal: true},
	"plist":                            {Verdict: VerdictRisky, Reason: "returns the content of any settings file the query names, which can hold secrets" + reasonMounted, Accepted: []string{"path"}, Paths: true},
	"portage_keywords":                 {Verdict: VerdictSafe},
	"portage_packages":                 {Verdict: VerdictSafe},
	"portage_use":                      {Verdict: VerdictSafe},
	"power_sensors":                    {Verdict: VerdictSafe},
	"powershell_events":                {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"preferences":                      {Verdict: VerdictRisky, Reason: "returns the settings of applications, which can hold secrets", NoName: []string{"username", "domain"}},
	"prefetch":                         {Verdict: VerdictSafe, Private: true, NoName: []string{"path"}},
	"process_envs":                     {Verdict: VerdictRisky, Reason: reasonEnvironment, Number: []string{"pid"}},
	"process_etw_events":               {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"process_events":                   {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"process_file_events":              {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"process_memory_map":               {Verdict: VerdictSafe, Number: []string{"pid"}},
	"process_namespaces":               {Verdict: VerdictSafe, Number: []string{"pid"}},
	"process_open_files":               {Verdict: VerdictSafe, Private: true, Number: []string{"pid"}},
	"process_open_handles":             {Verdict: VerdictSafe, Private: true, Accepted: []string{"pid"}},
	"process_open_pipes":               {Verdict: VerdictSafe},
	"process_open_sockets":             {Verdict: VerdictSafe, Accepted: []string{"pid"}, Number: []string{"pid"}},
	"processes":                        {Verdict: VerdictSafe, Number: []string{"pid"}},
	"programs":                         {Verdict: VerdictRisky, Reason: reasonUserPath},
	"prometheus_metrics":               {Verdict: VerdictClosed, Reason: "is always empty here, because a run has no list of targets"},
	"python_packages":                  {Verdict: VerdictSafe, NoName: []string{"directory"}},
	"quicklook_cache":                  {Verdict: VerdictSafe, Private: true},
	"recent_files":                     {Verdict: VerdictRisky, Reason: reasonUserPath},
	"registry":                         {Verdict: VerdictRisky, Reason: "returns any registry value the query names, which can hold secrets", Accepted: []string{"key"}},
	"routes":                           {Verdict: VerdictSafe, Minimal: true, Accepted: []string{"type"}},
	"rpm_package_files":                {Verdict: VerdictSafe},
	"rpm_packages":                     {Verdict: VerdictSafe, Minimal: true},
	"running_apps":                     {Verdict: VerdictSafe, Accepted: []string{"is_active"}},
	"safari_extensions":                {Verdict: VerdictSafe, Private: true},
	"sandboxes":                        {Verdict: VerdictSafe},
	"scheduled_tasks":                  {Verdict: VerdictSafe, Private: true},
	"screenlock":                       {Verdict: VerdictSafe},
	"seccomp_events":                   {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"secureboot":                       {Verdict: VerdictSafe, Minimal: true},
	"secureboot_certificates":          {Verdict: VerdictSafe},
	"security_profile_info":            {Verdict: VerdictSafe},
	"selinux_events":                   {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"selinux_settings":                 {Verdict: VerdictSafe},
	"services":                         {Verdict: VerdictSafe, Minimal: true},
	"shadow":                           {Verdict: VerdictClosed, Reason: "passes a user name of the query on to the directory server of a joined device"},
	"shared_folders":                   {Verdict: VerdictSafe},
	"shared_memory":                    {Verdict: VerdictSafe},
	"shared_resources":                 {Verdict: VerdictSafe},
	"sharing_preferences":              {Verdict: VerdictSafe},
	"shell_history":                    {Verdict: VerdictRisky, Reason: "returns typed commands, which often hold passwords", Accepted: []string{"uid"}},
	"shellbags":                        {Verdict: VerdictSafe, Private: true},
	"shimcache":                        {Verdict: VerdictSafe, Private: true},
	"signature":                        {Verdict: VerdictRisky, Reason: "reads any file the query names" + reasonMounted, Accepted: []string{"path", "hash_resources", "hash_executable"}, Paths: true},
	"sip_config":                       {Verdict: VerdictSafe, Minimal: true},
	"smbios_tables":                    {Verdict: VerdictSafe},
	"smc_keys":                         {Verdict: VerdictSafe, Accepted: []string{"key"}},
	"snap_packages":                    {Verdict: VerdictSafe},
	"socket_events":                    {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"ssh_configs":                      {Verdict: VerdictRisky, Reason: reasonLinkedFile, Accepted: []string{"uid"}},
	"startup_items":                    {Verdict: VerdictSafe, Private: true},
	"sudoers":                          {Verdict: VerdictSafe},
	"suid_bin":                         {Verdict: VerdictSafe},
	"syslog_events":                    {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"system_controls":                  {Verdict: VerdictRisky, Reason: "returns kernel secrets that only an administrator may read", Accepted: []string{"oid", "subsystem"}},
	"system_extensions":                {Verdict: VerdictSafe},
	"system_info":                      {Verdict: VerdictSafe, Minimal: true},
	"system_profiler":                  {Verdict: VerdictRisky, Reason: "returns system reports that can hold secrets", Accepted: []string{"data_type"}},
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
	"user_events":                      {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"user_groups":                      {Verdict: VerdictSafe},
	"user_interaction_events":          {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"user_ssh_keys":                    {Verdict: VerdictSafe, Private: true, Accepted: []string{"uid"}},
	"userassist":                       {Verdict: VerdictSafe, Private: true},
	"users":                            {Verdict: VerdictSafe, Minimal: true, NoName: []string{"include_remote"}, Accepted: []string{"username"}},
	"video_info":                       {Verdict: VerdictSafe},
	"virtual_memory_info":              {Verdict: VerdictSafe},
	"vscode_extensions":                {Verdict: VerdictSafe, Accepted: []string{"uid"}},
	"wifi_networks":                    {Verdict: VerdictSafe, Private: true, Accepted: []string{"last_connected", "passpoint", "roaming", "auto_login", "disabled"}},
	"wifi_status":                      {Verdict: VerdictSafe, Private: true},
	"wifi_survey":                      {Verdict: VerdictRisky, Reason: reasonHardware},
	"winbaseobj":                       {Verdict: VerdictSafe},
	"windows_crashes":                  {Verdict: VerdictClosed, Reason: "downloads debug symbols from a server into a folder on the device"},
	"windows_eventlog":                 {Verdict: VerdictClosed, Reason: "caller text goes into an event query that can name a file on another machine; the log can also hold secrets"},
	"windows_events":                   {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"windows_firewall_rules":           {Verdict: VerdictSafe},
	"windows_optional_features":        {Verdict: VerdictSafe},
	"windows_search":                   {Verdict: VerdictClosed, Reason: reasonSearch},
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
	"yara_events":                      {Verdict: VerdictClosed, Reason: "needs event collection, which stays off; the table would be empty"},
	"yara_file":                        {Verdict: VerdictRisky, Reason: "searches the content of any file the query names, and a rule can read any file of the device (include)" + reasonMounted, NoName: []string{"sigfile", "sigurl"}, Accepted: []string{"path", "sig_group", "sigrule"}, Paths: true, Opens: opensFile},
	"yara_process":                     {Verdict: VerdictRisky, Reason: "reads the memory of processes, and a rule can read any file of the device (include)" + reasonMounted, NoName: []string{"sigfile", "sigurl"}, Accepted: []string{"pid", "sig_group", "sigrule"}, Opens: opensFile},
	"ycloud_instance_metadata":         {Verdict: VerdictRisky, Reason: reasonMetadata, NoName: []string{"metadata_endpoint"}},
	"yum_sources":                      {Verdict: VerdictSafe, Private: true},
}

// Reasons that more than one entry has.
const (
	// reasonMounted ends the reason of the tables that open a file the asker chooses.
	reasonMounted = ", with all rights, network folders that the device mounts included"
	// reasonDirectory is the risk of the tables that ask the operating system for
	// the list of all accounts, and not for one number.
	reasonDirectory = "without a condition it can ask the directory server of a joined device for every account"
	// reasonUserPath is the risk of the tables that open a path from the home
	// folder or the part of the registry that a local user can write.
	reasonUserPath    = "opens a path that a local user can choose; on Windows a network path makes the device sign in to another machine"
	reasonNetworkPath = "the asker chooses a path, and a network path makes the device sign in to another machine"
	reasonLinkedFile  = "returns lines of a file that a local user can swap for a link to any file"
	// reasonLinkedFileWindows adds what such a link can do on Windows.
	reasonLinkedFileWindows = reasonLinkedFile + ", also a link to another machine, and the device then signs in there"
	reasonMetadata          = "sends a request to the metadata address of the cloud provider"
	reasonEnvironment       = "returns environment values, which often hold secrets"
	reasonHardware          = "acts on the device or sends a command to hardware"
	reasonKeychain          = "returns names and details of stored keys and passwords"
	reasonLXD               = "asks the LXD service, which runs with all rights"
	reasonSearch            = "text of the query goes into a request to the search service of the device, which covers the files of all users"
	reasonLXDRequest        = "a name of the query goes into a request to the LXD service, which runs with all rights"
)

// platformReviews replaces the entry of a table on one platform. It can only be
// stricter than the general entry.
var platformReviews = map[string]map[string]TableReview{
	"linux": {
		"groups":      {Verdict: VerdictRisky, Reason: reasonDirectory},
		"user_groups": {Verdict: VerdictRisky, Reason: reasonDirectory},
	},
	"windows": {
		"ai_agent_skills":   {Verdict: VerdictRisky, Reason: reasonUserPath, NoName: []string{"directory"}},
		"certificates":      {Verdict: VerdictRisky, Reason: reasonUserPath, NoName: []string{"path"}},
		"firefox_addons":    {Verdict: VerdictRisky, Reason: reasonUserPath, Accepted: []string{"uid"}},
		"jetbrains_plugins": {Verdict: VerdictRisky, Reason: reasonUserPath},
		"npm_packages":      {Verdict: VerdictRisky, Reason: reasonUserPath, NoName: []string{"directory", "path", "max_depth"}},
		// osquery looks for the program file only when a query reads one of these.
		"processes":         {Verdict: VerdictSafe, NoRead: []string{"path", "on_disk"}, Number: []string{"pid"}},
		"python_packages":   {Verdict: VerdictRisky, Reason: reasonUserPath, NoName: []string{"directory"}},
		"ssh_configs":       {Verdict: VerdictRisky, Reason: reasonLinkedFileWindows, Accepted: []string{"uid"}},
		"startup_items":     {Verdict: VerdictRisky, Reason: reasonUserPath},
		"user_ssh_keys":     {Verdict: VerdictRisky, Reason: reasonUserPath, Accepted: []string{"uid"}},
		"vscode_extensions": {Verdict: VerdictRisky, Reason: reasonUserPath, Accepted: []string{"uid"}},
		"device_file":       {Verdict: VerdictClosed, Reason: reasonNetworkPath},
		"device_hash":       {Verdict: VerdictClosed, Reason: reasonNetworkPath},
		"device_partitions": {Verdict: VerdictClosed, Reason: reasonNetworkPath},
		"file":              {Verdict: VerdictClosed, Reason: reasonNetworkPath},
		"hash":              {Verdict: VerdictClosed, Reason: reasonNetworkPath},
		"yara_file":         {Verdict: VerdictClosed, Reason: reasonNetworkPath},
		"yara_process":      {Verdict: VerdictClosed, Reason: reasonNetworkPath},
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
