// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// FuzzCheckQuery checks what must hold for any text: a refusal wraps
// ErrQueryRefused, and an accepted query is one line that passes again without a
// change and reads only safe tables and the tables with the Paths mark, which
// are opened here; over those, no pattern holds ~ or {.
func FuzzCheckQuery(f *testing.F) {
	for _, seed := range []string{
		queryCPU, queryMemory, queryOS, queryOSWindows, queryBIOS,
		"SELECT * FROM processes",
		"SELECT * FROM file",
		"SELECT 'it''s' || x'41' FROM uptime -- x",
		"SELECT * FROM (SELECT 1 AS a UNION ALL SELECT * FROM npm_packages) WHERE a = '/'",
		"SELECT p.name AS n FROM processes p LEFT JOIN users u USING (uid) WHERE n LIKE '%a' ESCAPE '\\' ORDER BY 1 DESC NULLS LAST LIMIT 5 OFFSET 2",
		"SELECT CASE days WHEN 1.5 THEN 'a' ELSE CAST(days AS text) END FROM uptime WHERE days IS NOT DISTINCT FROM 1",
		"SELECT name FROM users, last WHERE uid IN (1, 2) AND EXISTS (SELECT 1 FROM time)",
		"SELECT path FROM file WHERE path LIKE '/etc/%'",
		"SELECT path FROM file WHERE path NOT LIKE '{~x,/tmp}/%'",
		"SELECT p FROM (SELECT path AS p FROM hash) WHERE p LIKE '~x/%'",
		"SELECT f.path FROM users u, file f WHERE f.path LIKE '~' || u.username",
		"SELECT path FROM plist WHERE path LiKe (SELECT '/a' FROM time)",
		"SELECT path FROM yara_file WHERE path GLOB '/a*' ESCAPE '\\' AND sigrule = 'x'",
		"SELECT f.pid FROM process_open_files f JOIN processes p USING (pid) WHERE f.pid = 1 OR f.pid IN (2, 3) OR 4 = p.pid",
		"SELECT a+a FROM (SELECT days+days AS a FROM uptime) GROUP BY a HAVING count(*) > 1",
	} {
		f.Add(seed)
	}
	marked := slices.DeleteFunc(RiskyTables(), func(name string) bool { return !tableReviews[name].Paths })
	allowed := slices.Concat(SafeTables(), marked)
	f.Fuzz(func(t *testing.T, query string) {
		checked, err := CheckQuery("linux", allowed, query, marked...)
		if err != nil {
			if !errors.Is(err, ErrQueryRefused) || checked != nil {
				t.Fatalf("a refusal must wrap ErrQueryRefused and return no query: %v", err)
			}
			return
		}
		text := checked.SQL()
		if strings.ContainsAny(text, "\r\n\x00") || !strings.EqualFold(text[:7], "select ") {
			t.Fatalf("not a single SELECT line: %q", text)
		}
		if len(checked.Tables()) == 0 || slices.ContainsFunc(checked.Tables(), func(name string) bool { return !slices.Contains(allowed, name) }) {
			t.Fatalf("unexpected tables %v for %q", checked.Tables(), text)
		}
		if slices.ContainsFunc(checked.Tables(), func(name string) bool { return slices.Contains(marked, name) }) {
			assertCleanPatterns(t, text)
		}
		again, err := CheckQuery("linux", checked.Tables(), text, marked...)
		if err != nil {
			t.Fatalf("the second check refuses %q: %v", text, err)
		}
		if again.SQL() != text || !slices.Equal(again.Tables(), checked.Tables()) {
			t.Fatalf("the second check changes %q to %q", text, again.SQL())
		}
	})
}

// assertCleanPatterns requires a text without ~ and { after every LIKE and GLOB.
func assertCleanPatterns(t *testing.T, text string) {
	t.Helper()
	tokens, err := tokenize(text)
	if err != nil {
		t.Fatalf("an accepted query does not split: %v", err)
	}
	for i, token := range tokens {
		if !token.isWord("like") && !token.isWord("glob") {
			continue
		}
		pattern := tokenAt(tokens, i+1)
		if pattern.kind != tokenText || strings.ContainsAny(pattern.lower, "~{") {
			t.Fatalf("a pattern that osquery may expand in %q", text)
		}
	}
}
