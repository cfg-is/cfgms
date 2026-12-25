// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// installedProgramsSource is implemented by a SoftwareCollector that can list the
// programs installed for the whole machine. unread is the number of entries that
// could not be read. An error means the list as a whole could not be read; no
// programs, none unread and no error means there are no programs.
type installedProgramsSource interface {
	InstalledPrograms(ctx context.Context) (programs []pkgdna.SoftwareProgram, unread int, err error)
}

// installedSoftware is the inventory of one good read and the time of that read.
type installedSoftware struct {
	inventory pkgdna.SoftwareInventory
	readAt    time.Time
}

// buildSoftwareInventory cleans, de-duplicates, sorts and bounds programs.
// Entries with no name are left out. unread entries count in Total and make the
// list incomplete.
func buildSoftwareInventory(programs []pkgdna.SoftwareProgram, unread int) (pkgdna.SoftwareInventory, error) {
	cleaned := make([]pkgdna.SoftwareProgram, 0, len(programs))
	for _, p := range programs {
		p = pkgdna.SoftwareProgram{
			Name:      cleanSoftwareValue(p.Name),
			Version:   cleanSoftwareValue(p.Version),
			Publisher: cleanSoftwareValue(p.Publisher),
		}
		if p.Name != "" {
			cleaned = append(cleaned, p)
		}
	}
	slices.SortFunc(cleaned, compareSoftwarePrograms)
	cleaned = slices.Compact(cleaned)

	kept, err := softwareEntriesWithinBounds(cleaned)
	if err != nil {
		return pkgdna.SoftwareInventory{}, err
	}
	return pkgdna.SoftwareInventory{
		Programs: cleaned[:kept],
		Total:    len(cleaned) + unread,
		Complete: kept == len(cleaned) && unread == 0,
	}, nil
}

func compareSoftwarePrograms(a, b pkgdna.SoftwareProgram) int {
	if c := strings.Compare(a.Name, b.Name); c != 0 {
		return c
	}
	if c := strings.Compare(a.Version, b.Version); c != 0 {
		return c
	}
	return strings.Compare(a.Publisher, b.Publisher)
}

// cleanSoftwareValue makes s valid UTF-8 without control characters, cut at a
// rune border to at most MaxSoftwareValueBytes.
func cleanSoftwareValue(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if len(s) <= pkgdna.MaxSoftwareValueBytes {
		return s
	}
	end := pkgdna.MaxSoftwareValueBytes
	for !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

// softwareEntriesWithinBounds returns how many leading programs fit in the entry
// and canonical byte bounds.
func softwareEntriesWithinBounds(programs []pkgdna.SoftwareProgram) (int, error) {
	// The size without programs does not depend on the values of total and
	// complete, and each program adds the size it has alone.
	empty, err := softwareCanonicalSize(nil)
	if err != nil {
		return 0, err
	}
	size := empty
	limit := min(len(programs), pkgdna.MaxSoftwareEntries)
	for i := range limit {
		one, err := softwareCanonicalSize(programs[i : i+1])
		if err != nil {
			return 0, err
		}
		size += one - empty
		if size > pkgdna.MaxSoftwareCanonicalBytes {
			return i, nil
		}
	}
	return limit, nil
}

func softwareCanonicalSize(programs []pkgdna.SoftwareProgram) (int, error) {
	b, err := pkgdna.CanonicalizeFragment(pkgdna.SoftwareFragmentKind, "gatherer",
		pkgdna.SoftwareInventory{Programs: programs}.State())
	if err != nil {
		return 0, fmt.Errorf("software inventory size: %w", err)
	}
	return len(b), nil
}

// softwareFragment builds the host:software fragment and its envelope.
func softwareFragment(read installedSoftware) (*commonpb.Fragment, *commonpb.FragmentEnvelope, error) {
	frag, err := pkgdna.NewFragment(pkgdna.SoftwareFragmentKind, "gatherer", read.inventory.State())
	if err != nil {
		return nil, nil, err
	}
	return frag, &commonpb.FragmentEnvelope{
		Source:     "gatherer:software",
		ObservedAt: timestamppb.New(read.readAt),
		Confidence: "high",
	}, nil
}
