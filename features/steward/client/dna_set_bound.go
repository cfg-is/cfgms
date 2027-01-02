// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/types/known/timestamppb"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
)

const (
	// maxStoredFragmentsEncodedBytes bounds the encoded size of the stored host
	// fragment set. A DNA event carries the whole set in one control message, and a
	// full sync carries it in one transfer with the same limit of 8 MiB. The rest of
	// that limit is for the other fields of the message. Base64 makes canonical bytes
	// a third longer, so this is about 5.6 MiB of them.
	maxStoredFragmentsEncodedBytes = controlplaneInterfaces.MaxMessageBytes - 512*1024

	// fragmentEnvelopeBytes is more than the names, quotes, separators and optional
	// spaces of one fragment in protojson.
	fragmentEnvelopeBytes = 128

	// transferEnvelopeBytes is the part of the limit that a DNA transfer keeps for its
	// other fields and for the envelopes of its chunks.
	transferEnvelopeBytes = 128 * 1024

	// maxDriftRecordBytes is the largest drift record that the controller takes
	// (maxDriftDiffRecordBytes in features/controller/transport/dna_handler.go).
	maxDriftRecordBytes = 64 * 1024

	// maxJSONEscapedByte is the longest form of one byte in a JSON string: \u0000.
	maxJSONEscapedByte = 6

	hostOSFragmentID        = hostFactFragmentPrefix + "os"
	clusterFragmentIDPrefix = "cluster:"
)

// encodedFragmentBytes is an upper bound of the size of a fragment in a DNA event
// (protojson) and in a full sync (base64 of the proto message).
func encodedFragmentBytes(f *commonpb.Fragment) int {
	return fragmentEnvelopeBytes +
		maxJSONEscapedByte*(len(f.GetFragmentId())+len(f.GetAuthority())) +
		base64.StdEncoding.EncodedLen(len(f.GetFragmentHash())) +
		base64.StdEncoding.EncodedLen(len(f.GetCanonicalBytes()))
}

// boundRank orders fragments by how much the controller needs them, the most needed
// first. It refuses a snapshot without the facts of host:os for a steward that it
// knows, and it reads the clusters of the fleet from the cluster fragments.
func boundRank(id string) int {
	switch {
	case id == hostOSFragmentID:
		return 0
	case strings.HasPrefix(id, hostFactFragmentPrefix):
		return 1
	case strings.HasPrefix(id, clusterFragmentIDPrefix):
		return 2
	default:
		return 3
	}
}

// compareNeed orders the most needed fragments first (boundRank), and of these the
// smallest. The id decides between equal ones, so the order is always the same.
func compareNeed(a, b *commonpb.Fragment) int {
	return cmp.Or(
		cmp.Compare(boundRank(a.GetFragmentId()), boundRank(b.GetFragmentId())),
		cmp.Compare(encodedFragmentBytes(a), encodedFragmentBytes(b)),
		cmp.Compare(a.GetFragmentId(), b.GetFragmentId()))
}

// boundFragmentSet returns the fragments that fit in maxBytes, in their order, and
// the ids of those that do not. It leaves out the least needed fragments first, and
// of these the largest, so that the most resources stay. The same fragments give the
// same set in any order.
func boundFragmentSet(fragments []*commonpb.Fragment, maxBytes int) (kept []*commonpb.Fragment, leftOut []string) {
	for _, f := range slices.SortedFunc(slices.Values(fragments), compareNeed) {
		if size := encodedFragmentBytes(f); size <= maxBytes {
			maxBytes -= size
		} else {
			leftOut = append(leftOut, f.GetFragmentId())
		}
	}
	kept = slices.DeleteFunc(slices.Clone(fragments), func(f *commonpb.Fragment) bool {
		return slices.Contains(leftOut, f.GetFragmentId())
	})
	return kept, leftOut
}

// boundStoredFragments returns the part of fragments that may be stored: the set must
// fit in one message. What it leaves out is neither sent nor in the aggregate root.
// report tells the local log and the controller when that differs from the last time.
// The caller calls it without holding dnaMu.
func (c *TransportClient) boundStoredFragments(fragments []*commonpb.Fragment) (kept []*commonpb.Fragment, report func()) {
	kept, leftOut := boundFragmentSet(fragments, maxStoredFragmentsEncodedBytes)
	slices.Sort(leftOut)
	now := strings.Join(leftOut, "\n")
	if before, _ := c.fragmentsLeftOut.Swap(now).(string); before == now || now == "" {
		return kept, func() {}
	}
	return kept, func() { c.reportLeftOut(len(fragments), len(leftOut)) }
}

const fragmentsLeftOutMessage = "DNA is larger than one message to the controller; the largest fragments are left out"

func (c *TransportClient) reportLeftOut(total, leftOut int) {
	c.logger.Warn(fragmentsLeftOutMessage, "fragment_count", total, "left_out", leftOut,
		"max_encoded_bytes", maxStoredFragmentsEncodedBytes)
	c.EnqueueLog(&transportpb.LogEntry{
		Level:     transportpb.Severity_SEVERITY_WARNING,
		Message:   fragmentsLeftOutMessage,
		Timestamp: timestamppb.Now(),
		Fields: map[string]string{"source": "dna", "fragment_count": strconv.Itoa(total),
			"left_out": strconv.Itoa(leftOut)},
	})
}

// driftRecordBudget returns how many encoded bytes of drift records fit in one DNA
// transfer beside fragments.
func driftRecordBudget(fragments []*commonpb.Fragment) int {
	budget := controlplaneInterfaces.MaxMessageBytes - transferEnvelopeBytes
	for _, f := range fragments {
		budget -= encodedFragmentBytes(f)
	}
	return budget
}

// boundDriftRecords returns the JSON records that the controller can take in maxBytes,
// in their order. It leaves out each one above maxDriftRecordBytes. When the others do
// not all fit, the newest stay, and none that is older than one left out for room.
func boundDriftRecords(records [][]byte, maxBytes int) [][]byte {
	var kept [][]byte
	for _, record := range slices.Backward(records) {
		if len(record) > maxDriftRecordBytes {
			continue
		}
		if maxBytes -= base64.StdEncoding.EncodedLen(len(record)) + len(`"",`); maxBytes < 0 {
			break
		}
		kept = append(kept, record)
	}
	slices.Reverse(kept)
	return kept
}

// attributeBytes returns the size of an attribute and a separator in a JSON object.
func attributeBytes(key, value string) (int, error) {
	entry, err := json.Marshal(map[string]string{key: value})
	return len(entry) - len(`{}`) + len(`,`), err
}

// boundAttributes returns the attributes that fit in maxBytes as one JSON object. It
// leaves out the largest first.
func boundAttributes(attributes map[string]string, maxBytes int) (map[string]string, error) {
	sizes := make(map[string]int, len(attributes))
	for key, value := range attributes {
		size, err := attributeBytes(key, value)
		if err != nil {
			return nil, err
		}
		sizes[key] = size
	}
	maxBytes -= len(`{}`) - len(`,`) // no separator follows the last attribute
	kept := make(map[string]string, len(attributes))
	for _, key := range slices.SortedFunc(maps.Keys(sizes), func(a, b string) int {
		return cmp.Or(cmp.Compare(sizes[a], sizes[b]), cmp.Compare(a, b))
	}) {
		if maxBytes -= sizes[key]; maxBytes < 0 {
			break
		}
		kept[key] = attributes[key]
	}
	return kept, nil
}

// marshalBaseline returns the attributes of an observe sweep request as JSON. The
// controller uses them to choose the modules of the sweep, so a request without the
// largest values is better than one that cannot be sent.
func marshalBaseline(attributes map[string]string) ([]byte, error) {
	baseline, err := json.Marshal(attributes)
	if err != nil || len(baseline) <= maxStoredFragmentsEncodedBytes {
		return baseline, err
	}
	kept, err := boundAttributes(attributes, maxStoredFragmentsEncodedBytes)
	if err != nil {
		return nil, err
	}
	return json.Marshal(kept)
}
