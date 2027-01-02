// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"slices"
	"strings"
)

// wordSet builds a set from words separated by white space.
func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, word := range strings.Fields(words) {
		set[word] = true
	}
	return set
}

// sqliteKeywords is the full keyword list of the SQLite version in go.mod. A
// test compares it with the list inside the library.
var sqliteKeywords = wordSet(`
	abort action add after all alter always analyze and as asc attach
	autoincrement before begin between by cascade case cast check collate
	column commit conflict constraint create cross current current_date
	current_time current_timestamp database default deferrable deferred delete
	desc detach distinct do drop each else end escape except exclude exclusive
	exists explain fail filter first following for foreign from full generated
	glob group groups having if ignore immediate in index indexed initially
	inner insert instead intersect into is isnull join key last left like limit
	match materialized natural no not nothing notnull null nulls of offset on or
	order others outer over partition plan pragma preceding primary query raise
	range recursive references regexp reindex release rename replace restrict
	returning right rollback row rows savepoint select set table temp temporary
	then ties to transaction trigger unbounded union unique update using vacuum
	values view virtual when where window with without`)

// allowedKeywords may stand in any query. Every other keyword is refused
// unless it is the name of a table or a column that the query uses.
var allowedKeywords = wordSet(`
	select distinct all from where and or not in is null like escape glob between
	exists case when then else end cast as join inner left outer cross on using
	group by having order asc desc nulls first last limit offset union except
	intersect collate`)

// neverKeywords are refused also when a column has that name.
var neverKeywords = wordSet(`
	with recursive natural pragma attach detach values match regexp window over
	create drop alter insert update delete replace explain vacuum analyze
	reindex begin commit rollback savepoint`)

// parenKeywords are the keywords that may stand directly before "(".
var parenKeywords = wordSet(`
	select distinct all from where and or not in is like escape glob between
	exists case when then else cast join on using by having limit offset`)

// allowedFunctions holds no function that makes a large value from a short
// query, reads anything outside its arguments, or keeps state.
var allowedFunctions = wordSet(`
	count sum total avg min max abs round length lower upper trim ltrim rtrim
	substr substring instr coalesce ifnull nullif iif typeof group_concat
	date time datetime julianday unixepoch strftime`)

// textAfter are the keywords that may stand directly before a string. After
// any other word SQLite would read the string as a name or as an alias.
var textAfter = wordSet(`
	select distinct all where and or not is like escape glob between case when
	then else on by having`)

// rowIDNames are the names SQLite gives to a row number. They are refused
// unless a table of the query has a real column of that name.
var rowIDNames = wordSet(`rowid _rowid_ oid`)

// bannedColumns may not be named in any query. On Linux a query that names one
// makes osquery enter another container namespace. This ban does not depend on
// the table review.
var bannedColumns = wordSet(`pid_with_namespace mount_namespace_id`)

// checkFirstWord refuses anything that is not a SELECT.
func checkFirstWord(tokens []token) error {
	if len(tokens) == 0 || !tokens[0].isWord("select") {
		return refuse("the query must start with SELECT")
	}
	for _, t := range tokens {
		if t.kind == tokenWord && neverKeywords[t.lower] {
			return refuse("the word %s is not allowed in a query", show(t.raw))
		}
	}
	return nil
}

// checkWords checks every word against the keyword and function lists. known
// holds the names of the tables of the query and of their columns.
func checkWords(tokens []token, known map[string]bool) error {
	for i, t := range tokens {
		if t.kind != tokenWord {
			continue
		}
		if err := checkWord(t, known); err != nil {
			return err
		}
		after := tokenAt(tokens, i+1)
		if after.isSign("(") {
			if err := checkCall(t); err != nil {
				return err
			}
		}
		place, limited := keywordPlaces[t.lower]
		if limited && !known[t.lower] && !place(tokenAt(tokens, i-1), after, known) {
			return refuse("the word %s is not allowed at this place", show(t.raw))
		}
	}
	return checkCaseEnds(tokens, known)
}

// tokenAt returns token i, or an empty sign outside the query.
func tokenAt(tokens []token, i int) token {
	if i < 0 || i >= len(tokens) {
		return token{kind: tokenSign}
	}
	return tokens[i]
}

// keywordPlaces covers the allowed keywords that SQLite also accepts as plain
// names. Each may stand only where it is a keyword, so that it cannot be an
// alias that checkCost does not see.
var keywordPlaces = map[string]func(before, after token, known map[string]bool) bool{
	"by": func(before, _ token, _ map[string]bool) bool {
		return before.isWord("group") || before.isWord("order")
	},
	"cast":  func(_, after token, _ map[string]bool) bool { return after.isSign("(") },
	"nulls": func(_, after token, _ map[string]bool) bool { return after.isWord("first") || after.isWord("last") },
	"first": afterNulls,
	"last":  afterNulls,
	"inner": beforeJoin,
	"outer": beforeJoin,
	"cross": beforeJoin,
	"left":  func(_, after token, _ map[string]bool) bool { return after.isWord("join") || after.isWord("outer") },
	"offset": func(before, after token, _ map[string]bool) bool {
		return before.kind == tokenNumber && after.kind == tokenNumber
	},
	"asc":  sortDirection,
	"desc": sortDirection,
	"like": matchOperator,
	"glob": matchOperator,
}

func afterNulls(before, _ token, _ map[string]bool) bool { return before.isWord("nulls") }

func beforeJoin(_, after token, _ map[string]bool) bool { return after.isWord("join") }

func matchOperator(before, _ token, known map[string]bool) bool {
	return before.isWord("not") || endsOperand(before, known)
}

// afterDirection are the words that may follow ASC and DESC.
var afterDirection = wordSet(`nulls limit union except intersect`)

func sortDirection(before, after token, known map[string]bool) bool {
	end := after.raw == "" || after.isSign(",") || after.isSign(")") ||
		(after.kind == tokenWord && afterDirection[after.lower])
	return end && endsOperand(before, known)
}

// isPlainKeyword reports whether a word is an allowed keyword and not also the
// name of a table or a column of the query.
func isPlainKeyword(t token, known map[string]bool) bool {
	return t.kind == tokenWord && allowedKeywords[t.lower] && !known[t.lower]
}

// endsOperand reports whether a token can be the last one of an expression.
func endsOperand(t token, known map[string]bool) bool {
	if t.kind == tokenSign {
		return t.raw == ")"
	}
	return !isPlainKeyword(t, known) || t.lower == "null" || t.lower == "end"
}

// checkCaseEnds refuses an END without a CASE, which SQLite reads as a name.
func checkCaseEnds(tokens []token, known map[string]bool) error {
	open := 0
	for _, t := range tokens {
		switch {
		case t.isWord("case"):
			open++
		case !t.isWord("end") || known["end"]:
		case open == 0:
			return refuse("the word END has no CASE")
		default:
			open--
		}
	}
	return nil
}

func checkWord(t token, known map[string]bool) error {
	if strings.HasPrefix(t.lower, "sqlite_") || strings.HasPrefix(t.lower, "pragma_") {
		return refuse("the name %s belongs to SQLite and is not allowed", show(t.raw))
	}
	if known[t.lower] || allowedKeywords[t.lower] {
		return nil
	}
	if sqliteKeywords[t.lower] {
		return refuse("the word %s is not allowed in a query", show(t.raw))
	}
	if rowIDNames[t.lower] {
		return refuse("the tables of the query have no column %s", show(t.raw))
	}
	return nil
}

// checkCall checks a word that stands directly before "(".
func checkCall(t token) error {
	if sqliteKeywords[t.lower] {
		if parenKeywords[t.lower] {
			return nil
		}
		return refuse("an opening bracket is not allowed after the word %s", show(t.raw))
	}
	if !allowedFunctions[t.lower] {
		return refuse("the function %s is not allowed", show(t.raw))
	}
	return nil
}

// checkBanned refuses a banned column name anywhere in the query: as a column,
// an alias or an output name, and as a string of the same spelling.
func checkBanned(tokens []token, banned map[string]bool) error {
	for _, t := range tokens {
		if t.kind == tokenWord && banned[t.lower] {
			return refuse("the name %s may not be used in this query, because that column changes what the table reads",
				show(t.raw))
		}
		if t.kind == tokenText && banned[t.lower] {
			return refuse("the text '%s' may not be used in this query, because a column of that name changes what the table reads",
				show(t.lower))
		}
	}
	return nil
}

// patternEnds are the words that may follow the pattern of a LIKE or GLOB. None
// of them makes the pattern part of a longer expression.
var patternEnds = wordSet(`
	and or then else end when as from where group having order limit union
	except intersect join inner left cross on`)

// checkPatterns holds the rule of the tables with the Paths mark: osquery reads
// the value after LIKE as a file pattern, so it must be one text that the check
// can see, without the two signs that the system expands. It holds for every
// LIKE and GLOB of the query, because a subquery can give a column another name.
func checkPatterns(tokens []token, table string) error {
	for i, t := range tokens {
		if !t.isWord("like") && !t.isWord("glob") {
			continue
		}
		pattern := tokenAt(tokens, i+1)
		if pattern.kind == tokenText && strings.ContainsAny(pattern.lower, "~{") {
			return refuse("with the table %s the text after LIKE or GLOB may not hold ~ or {", show(table))
		}
		if pattern.kind != tokenText || !endsPattern(tokenAt(tokens, i+2)) {
			return refuse("with the table %s, LIKE and GLOB take one text in single quotes and nothing more", show(table))
		}
	}
	return nil
}

// endsPattern reports whether a token ends the expression before it.
func endsPattern(t token) bool {
	switch t.kind {
	case tokenWord:
		return patternEnds[t.lower]
	case tokenSign:
		return t.raw == "" || t.raw == ")" || t.raw == ","
	}
	return false
}

// checkTexts runs the rules for the strings of a query. paths names a table of
// the query with the Paths mark, or is empty.
func checkTexts(tokens []token, paths string) error {
	if paths != "" {
		if err := checkPatterns(tokens, paths); err != nil {
			return err
		}
	}
	return checkTextPlaces(tokens)
}

// checkTextPlaces refuses a string wherever SQLite would read it as a name: as
// a table, a schema, an alias or a column of USING.
func checkTextPlaces(tokens []token) error {
	for i, t := range tokens {
		if t.kind == tokenText && !textAllowedAt(tokens, i) {
			return refuse("text in single quotes is not allowed as a name or an alias; write names without quotes")
		}
	}
	return nil
}

func textAllowedAt(tokens []token, i int) bool {
	if i == 0 {
		return false
	}
	if i+1 < len(tokens) && (tokens[i+1].isSign(".") || tokens[i+1].isSign("(")) {
		return false
	}
	before := tokens[i-1]
	switch before.kind {
	case tokenWord:
		return textAfter[before.lower]
	case tokenSign:
		return !slices.Contains([]string{")", "."}, before.raw)
	}
	return false
}
