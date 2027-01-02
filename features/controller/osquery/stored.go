// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package osquery

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/cfgis/cfgms/api/proto/common"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
)

// ErrNoStoredFact says that the DNA holds no fragment for a stored kind.
var ErrNoStoredFact = errors.New("osquery: no stored fact")

const (
	customPropertiesKind = "custom_properties"
	osqueryAuthority     = "osquery"
)

// attributes are the string values of one DNA fragment.
type attributes map[string]string

// first returns the first value that is not empty among the names.
func (a attributes) first(names ...string) string {
	for _, name := range names {
		if a[name] != "" {
			return a[name]
		}
	}
	return ""
}

// storedKind says which fragment holds a stored kind and how its attributes
// fill the columns.
type storedKind struct {
	fragment string
	row      func(a attributes, authority string) map[string]string
}

var storedRows = map[string]storedKind{
	"os":       {fragment: "host:os", row: osRow},
	"hardware": {fragment: "host:bios", row: hardwareRow},
	"cpu":      {fragment: "host:cpu", row: cpuRow},
	"memory":   {fragment: "host:memory", row: memoryRow},
}

// StoredSource is what the controller has stored about one device.
type StoredSource struct {
	// DNA is the DNA stored last.
	DNA *common.DNA
	// StoredAt is the time the DNA was stored.
	StoredAt time.Time
	// Tags are the operator tags.
	Tags []string
	// TagsChangedAt is the time the tags were last changed.
	TagsChangedAt time.Time
}

// StoredFacts returns the rows of one device for a stored fact kind, or for a mixed
// kind on a platform where it is stored, keyed by the column names of the kind, and their
// time. Every column is present and is empty when the device reported no value.
//
// The kind custom_properties comes from the operator tags: one row per tag, in
// the order of the sorted tags, with the time of the last tag change, which is
// zero when there is none. The kind software has one row for each program of its
// fragment, and firewall_state one for each profile; SetStored says when the list is
// not complete or the state of a profile is not known. Every other kind comes
// from one fragment of the DNA and has one row. The time is that of the fragment's envelope, else that of the
// last DNA update, else the time the DNA was stored.
//
// It returns ErrNoStoredFact when the DNA is nil or lacks the fragment, an
// *UnknownFactKindError for a name outside the registry, and another error for a
// live kind or a fragment that cannot be decoded.
func StoredFacts(kind FactKind, stored StoredSource) ([]map[string]string, time.Time, error) {
	rows, observed, _, err := storedFacts(kind, stored)
	return rows, observed, err
}

// storedFacts is StoredFacts with what the rows lack: notAll says why they are not all
// that the device has, and is empty when they are.
func storedFacts(kind FactKind, stored StoredSource) (rows []map[string]string, observed time.Time, notAll string, _ error) {
	known, err := LookupFactKind(kind.Name)
	if err != nil {
		return nil, time.Time{}, "", &UnknownFactKindError{Name: shown(kind.Name)}
	}
	switch known.Name {
	case customPropertiesKind:
		return tagRows(stored.Tags), stored.TagsChangedAt, "", nil
	case softwareKind:
		return softwareRows(stored)
	case firewallKind:
		return firewallRows(stored)
	}
	source, ok := storedRows[known.Name]
	if !ok {
		return nil, time.Time{}, "", fmt.Errorf("osquery: fact kind %s is not a stored kind", known.Name)
	}
	fragment := findFragment(stored.DNA, source.fragment)
	if fragment == nil {
		return nil, time.Time{}, "", ErrNoStoredFact
	}
	values, err := fragmentAttributes(fragment)
	if err != nil {
		return nil, time.Time{}, "", fmt.Errorf("osquery: fragment %s: %w", source.fragment, err)
	}
	row := source.row(values, fragment.GetAuthority())
	return []map[string]string{row}, observedTime(stored, source.fragment), "", nil
}

// softwareRows returns one row for each program of the host:software fragment.
func softwareRows(stored StoredSource) ([]map[string]string, time.Time, string, error) {
	fragment := findFragment(stored.DNA, pkgdna.SoftwareFragmentKind)
	if fragment == nil {
		return nil, time.Time{}, "", ErrNoStoredFact
	}
	inventory, err := pkgdna.DecodeSoftwareInventory(fragment.GetCanonicalBytes())
	if err != nil {
		return nil, time.Time{}, "", fmt.Errorf("osquery: fragment %s: %w", pkgdna.SoftwareFragmentKind, err)
	}
	rows := make([]map[string]string, len(inventory.Programs))
	for i, program := range inventory.Programs {
		rows[i] = map[string]string{"name": program.Name, "version": program.Version, "publisher": program.Publisher}
	}
	var notAll string
	switch {
	case inventory.Complete:
	case inventory.Total > len(rows):
		notAll = fmt.Sprintf("the list is not complete: the device reported %d of %d programs", len(rows), inventory.Total)
	default:
		// A record that is marked incomplete and counts no program beyond its rows. A
		// steward counts each entry it cannot read in Total, so its cut list takes the
		// case above; this text is for a record of any other form.
		notAll = "the list is not complete: some entries could not be read"
	}
	return rows, observedTime(stored, pkgdna.SoftwareFragmentKind), notAll, nil
}

// firewallRows returns one row for each profile of the host:firewall fragment.
func firewallRows(stored StoredSource) ([]map[string]string, time.Time, string, error) {
	fragment := findFragment(stored.DNA, pkgdna.FirewallFragmentKind)
	if fragment == nil {
		return nil, time.Time{}, "", ErrNoStoredFact
	}
	profiles, err := pkgdna.DecodeFirewallProfiles(fragment.GetCanonicalBytes())
	if err != nil {
		return nil, time.Time{}, "", fmt.Errorf("osquery: fragment %s: %w", pkgdna.FirewallFragmentKind, err)
	}
	rows := make([]map[string]string, len(profiles))
	var unknown []string
	for i, profile := range profiles {
		rows[i] = map[string]string{"name": profile.Name, "state": profile.State}
		if profile.State == pkgdna.FirewallUnknown {
			unknown = append(unknown, profile.Name)
		}
	}
	var notAll string
	if len(unknown) > 0 {
		notAll = "the device could not read the state of these firewall profiles: " + strings.Join(unknown, ", ")
	}
	return rows, observedTime(stored, pkgdna.FirewallFragmentKind), notAll, nil
}

func findFragment(dna *common.DNA, id string) *common.Fragment {
	for _, fragment := range dna.GetFragments() {
		if fragment.GetFragmentId() == id {
			return fragment
		}
	}
	return nil
}

// fragmentAttributes decodes a fragment whose values are all text.
func fragmentAttributes(fragment *common.Fragment) (attributes, error) {
	decoded, err := pkgdna.DecodeCanonicalFragment(fragment.GetCanonicalBytes())
	if err != nil {
		return nil, err
	}
	values := make(attributes, len(decoded))
	for name, value := range decoded {
		text, ok := value.(string)
		if !ok {
			return nil, errors.New("a value is not text")
		}
		values[name] = text
	}
	return values, nil
}

func observedTime(stored StoredSource, fragmentID string) time.Time {
	dna := stored.DNA
	for _, stamp := range []*timestamppb.Timestamp{dna.GetEnvelopes()[fragmentID].GetObservedAt(), dna.GetLastUpdated()} {
		// A missing time and the Unix epoch both mean that none was recorded.
		if stamp.GetSeconds() != 0 || stamp.GetNanos() != 0 {
			return stamp.AsTime()
		}
	}
	return stored.StoredAt
}

// The attribute names below are those of the steward's gatherers (Linux, macOS
// and Windows) and of its osquery source.

func osRow(a attributes, authority string) map[string]string {
	// The gatherers report the family as "os" and the name apart from it.
	family, name := a["os"], a.first("os_name", "windows_caption")
	version := a.first("os_version", "os_version_id", "windows_version", "version")
	if authority == osqueryAuthority {
		family, name, version = osqueryOS(a)
	}
	return map[string]string{
		"os":             family,
		"name":           name,
		"version":        version,
		"kernel_version": a["kernel_version"],
		"build":          a.first("os_build", "windows_build_number", "build"),
		"hostname":       a["hostname"],
		"domain_name":    a["domain_name"],
	}
}

// osqueryOS returns the family, name and version of a device from the table os_version of
// osquery, as the gatherers report them. osquery gives the name as "os" and the
// distribution or family as "platform". On Windows its name starts with the maker and its
// version has no update revision, which is a column of its own.
func osqueryOS(a attributes) (family, name, version string) {
	family, name, version = osqueryFamily(a["platform"]), a["os"], a["version"]
	if family != "windows" {
		return family, name, version
	}
	if version != "" && a["revision"] != "" {
		version += "." + a["revision"]
	}
	return family, strings.TrimPrefix(name, "Microsoft "), version
}

// osqueryFamily returns the operating system family of an osquery platform,
// which names the distribution on Linux.
func osqueryFamily(platform string) string {
	switch platform {
	case "", "windows", "darwin":
		return platform
	}
	return "linux"
}

func hardwareRow(a attributes, _ string) map[string]string {
	return map[string]string{
		"manufacturer":        a.first("system_manufacturer", "hardware_vendor"),
		"model":               a.first("system_product_name", "system_model", "hardware_model"),
		"serial_number":       a.first("system_serial_number", "hardware_serial"),
		"bios_vendor":         a.first("bios_vendor", "bios_manufacturer"),
		"bios_version":        a["bios_version"],
		"virtualization_type": virtualizationType(a["virtualization_type"]),
	}
}

// virtualizationType gives a platform one name: the Linux gatherer passes on the names
// of systemd, which differ from those of the Windows gatherer for two platforms.
func virtualizationType(reported string) string {
	switch reported {
	case "microsoft":
		return "hyperv"
	case "oracle":
		return "virtualbox"
	}
	return reported
}

func cpuRow(a attributes, _ string) map[string]string {
	physical := decimal(a.first("cpu_physical_cores", "cpu_cores"))
	if physical == "" {
		// Linux reports the cores of one socket and the number of sockets.
		physical = product(a["cpu_cores_per_socket"], a["cpu_sockets"])
	}
	return map[string]string{
		"model":          a.first("cpu_model", "cpu_name", "cpu_brand", "model"),
		"vendor":         a.first("cpu_vendor", "cpu_manufacturer", "manufacturer"),
		"arch":           a["cpu_arch"],
		"physical_cores": physical,
		"logical_cores": decimal(a.first("cpu_logical_cores", "cpu_logical_processors",
			"cpu_logical_count", "proc_cpu_count", "cpu_count")),
	}
}

func memoryRow(a attributes, _ string) map[string]string {
	// Windows without wmic reports only the sum of its modules.
	total := decimal(a.first("memory_total_bytes", "physical_memory"))
	if total == "" {
		total = product(a["memory_total_kb"], "1024")
	}
	if total == "" {
		total = decimal(a["memory_modules_total_capacity"])
	}
	return map[string]string{
		"total_bytes":  total,
		"module_count": decimal(a["memory_module_count"]),
	}
}

// decimal returns the text as a plain decimal number, or empty when it is not a
// whole number of zero or more.
func decimal(text string) string {
	n, err := strconv.ParseUint(strings.TrimSpace(text), 10, 64)
	if err != nil {
		return ""
	}
	return strconv.FormatUint(n, 10)
}

// product multiplies two whole numbers. It returns empty when either is not one
// or the result does not fit.
func product(left, right string) string {
	a, errA := strconv.ParseUint(left, 10, 64)
	b, errB := strconv.ParseUint(right, 10, 64)
	if errA != nil || errB != nil || (b != 0 && a > math.MaxUint64/b) {
		return ""
	}
	return strconv.FormatUint(a*b, 10)
}

// tagRows returns one row per tag, sorted.
func tagRows(tags []string) []map[string]string {
	sorted := slices.Sorted(slices.Values(tags))
	rows := make([]map[string]string, len(sorted))
	for i, tag := range sorted {
		rows[i] = map[string]string{"name": tag}
	}
	return rows
}
