// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package file

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/cfgis/cfgms/pkg/logging/interfaces"
)

// errNotEncodable stands for an encoding error, whose text can quote a value.
var errNotEncodable = errors.New("an edited log entry cannot be encoded")

// withoutNewlines removes newline characters.
var withoutNewlines = strings.NewReplacer("\n", "", "\r", "")

// splitAfterNewline is a bufio.SplitFunc for lines that keep their newline.
func splitAfterNewline(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i+1], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// editLine returns the edited line and whether it differs from line. The line's
// newline stays. A blank line never changes.
func editLine(edit interfaces.StoredEntryEdit, line []byte) ([]byte, bool, error) {
	body := bytes.TrimRight(line, "\r\n")
	newline := line[len(body):]
	if len(bytes.TrimSpace(body)) == 0 {
		return line, false, nil
	}

	entry, ok := decodeEntry(body)
	if !ok {
		text, changed := edit.Damaged(string(body))
		return joinIfChanged(line, []byte(withoutNewlines.Replace(text)), newline, changed)
	}
	if !edit.Entry(&entry) {
		return line, false, nil
	}
	edited, err := replaceValues(body, &entry)
	if err != nil {
		return nil, false, err
	}
	return joinIfChanged(line, edited, newline, true)
}

// joinIfChanged returns body with newline, or line when they are the same or
// changed is false.
func joinIfChanged(line, body, newline []byte, changed bool) ([]byte, bool, error) {
	if !changed {
		return line, false, nil
	}
	edited := slices.Concat(body, newline)
	return edited, !bytes.Equal(edited, line), nil
}

// decodeEntry decodes a line that is one JSON object and nothing else.
func decodeEntry(body []byte) (interfaces.LogEntry, bool) {
	var entry interfaces.LogEntry
	if bytes.TrimSpace(body)[0] != '{' {
		return entry, false // null decodes without an error
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&entry); err != nil {
		return entry, false
	}
	_, err := dec.Token()
	return entry, errors.Is(err, io.EOF)
}

// replaceValues returns body with the message and fields of entry. Every other
// byte stays, so fields of the entry that this build does not know stay too.
func replaceValues(body []byte, entry *interfaces.LogEntry) ([]byte, error) {
	message, err := json.Marshal(entry.Message)
	if err != nil {
		return nil, errNotEncodable
	}
	fields := []byte("{}")
	if len(entry.Fields) > 0 {
		if fields, err = json.Marshal(entry.Fields); err != nil {
			return nil, errNotEncodable
		}
	}
	body, err = replaceValue(body, "message", message, entry.Message == "")
	if err != nil {
		return nil, err
	}
	return replaceValue(body, "fields", fields, len(entry.Fields) == 0)
}

// replaceValue returns body, a JSON object, with value as the value of the
// top-level key. A key that body does not have is added at the end, unless the
// value is empty.
//
// It walks the object for the position of the value. A text search for the key
// would also find it in an object that is the value of an earlier key.
func replaceValue(body []byte, key string, value []byte, empty bool) ([]byte, error) {
	start, end, err := findValue(body, key)
	if err != nil {
		return nil, errNotEncodable
	}
	if end > 0 {
		return slices.Concat(body[:start], value, body[end:]), nil
	}
	if empty {
		return body, nil
	}
	last := bytes.LastIndexByte(body, '}')
	member := slices.Concat([]byte(`"`+key+`":`), value)
	if !bytes.HasSuffix(bytes.TrimSpace(body[:last]), []byte("{")) {
		member = slices.Concat([]byte(","), member)
	}
	return slices.Concat(body[:last], member, body[last:]), nil
}

// findValue returns the position of the value of the top-level key in body, a
// JSON object. end is 0 when body does not have the key. As in the decoding of
// an entry, the case of the key does not matter and the last one counts.
func findValue(body []byte, key string) (start, end int, err error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if _, err := dec.Token(); err != nil {
		return 0, 0, err
	}
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return 0, 0, err
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return 0, 0, err
		}
		if text, ok := name.(string); ok && strings.EqualFold(text, key) {
			end = int(dec.InputOffset())
			start = end - len(value)
		}
	}
	return start, end, nil
}
