// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import "slices"

const (
	// maxTables is the number of table instances a query may read. A table
	// that is joined with itself counts each time.
	maxTables = 4
	// MaxTableOpenings is the number of openings of risky tables that one query can
	// need: it reads no more tables than that.
	MaxTableOpenings = maxTables
	// maxNesting bounds nested brackets.
	maxNesting = 30
	// maxWords bounds the words and values of a query.
	maxWords = 600
	// maxSelects bounds the SELECTs of a query, and maxSelectDepth how deep they
	// stand inside each other, the outer one included. SQLite can generate the
	// code of a subquery twice for each level around it, so the work doubles
	// with each level, and nothing can stop SQLite while it compiles.
	maxSelects     = 8
	maxSelectDepth = 4
)

// shape is what the structure of a query says before SQLite sees it.
type shape struct {
	// tables lists the names after FROM, JOIN and the commas of a FROM list,
	// in lower case, with repeats.
	tables []string
	// star is set for SELECT * and t.*, but not for count(*).
	star bool
	// compound is set for UNION, EXCEPT and INTERSECT.
	compound bool
}

// bracket is the state inside one level of brackets.
type bracket struct {
	query bool // a SELECT stands on this level
	from  bool // inside a FROM list, where a comma starts a new table
	table bool // the next token must be a table or an opening bracket
	using bool // inside USING (...)
}

// shapeWalker reads the tokens once and tracks the FROM lists. It decides which
// words are tables. A wrong decision cannot let a table through: the compile
// check only knows the tables found here.
type shapeWalker struct {
	tokens []token
	open   []bracket
	words  int
	// selects counts the SELECTs so far.
	selects int
	shape   shape
}

func readShape(tokens []token) (shape, error) {
	w := &shapeWalker{tokens: tokens, open: []bracket{{}}}
	for i, t := range tokens {
		if err := w.step(i, t); err != nil {
			return shape{}, err
		}
	}
	if len(w.open) != 1 {
		return shape{}, refuse("a bracket is not closed")
	}
	if err := w.checkSize(); err != nil {
		return shape{}, err
	}
	return w.shape, nil
}

func (w *shapeWalker) top() *bracket { return &w.open[len(w.open)-1] }

func (w *shapeWalker) at(i int) token { return tokenAt(w.tokens, i) }

func (w *shapeWalker) step(i int, t token) error {
	if t.kind != tokenSign {
		w.words++
	}
	if t.isWord("select") {
		if err := w.countSelect(); err != nil {
			return err
		}
	}
	if w.top().table {
		return w.tablePlace(i, t)
	}
	switch t.kind {
	case tokenSign:
		return w.sign(i, t)
	case tokenWord:
		return w.word(i, t)
	case tokenText:
		if w.top().using {
			return refuse("text in single quotes is not allowed as a column name")
		}
	}
	return nil
}

// countSelect bounds the number and the depth of the SELECTs.
func (w *shapeWalker) countSelect() error {
	w.selects++
	w.top().query = true
	depth := 0
	for _, level := range w.open {
		if level.query {
			depth++
		}
	}
	switch {
	case w.selects > maxSelects:
		return refuse("the query has more than %d SELECTs", maxSelects)
	case depth > maxSelectDepth:
		return refuse("the query has more than %d SELECTs inside each other", maxSelectDepth)
	}
	return nil
}

// tablePlace handles the token at a place where a table must stand.
func (w *shapeWalker) tablePlace(i int, t token) error {
	top := w.top()
	top.table = false
	switch {
	case t.isSign("("):
		top.from = true
		return w.push(bracket{table: true})
	case t.isWord("select") && len(w.open) > 1 && w.at(i-1).isSign("("):
		return nil // a subquery
	case t.kind == tokenText:
		return refuse("a table name in quotes is not allowed; write it without quotes")
	case t.kind != tokenWord:
		return refuse("a table name is missing after FROM, JOIN or a comma")
	case w.at(i + 1).isSign("."):
		return refuse("a database name before a table name is not allowed")
	case w.at(i + 1).isSign("("):
		return refuse("table functions are not allowed")
	}
	top.from = true
	w.shape.tables = append(w.shape.tables, t.lower)
	return nil
}

func (w *shapeWalker) push(b bracket) error {
	if len(w.open) > maxNesting {
		return refuse("the query has more than %d nested brackets", maxNesting)
	}
	w.open = append(w.open, b)
	return nil
}

func (w *shapeWalker) sign(i int, t token) error {
	top := w.top()
	switch t.raw {
	case "(":
		return w.push(bracket{using: w.at(i - 1).isWord("using")})
	case ")":
		if len(w.open) == 1 {
			return refuse("a closing bracket has no opening bracket")
		}
		w.open = w.open[:len(w.open)-1]
	case ",":
		top.table = top.from
	case "*":
		w.shape.star = w.shape.star || isStarSelect(w.at(i-1))
	case ".":
		if w.at(i - 2).isSign(".") {
			return refuse("a name may have at most one dot, as in table.column")
		}
	}
	return nil
}

// isStarSelect reports whether a * after this token stands for all columns. In
// count(*) and in a product another token stands before it.
func isStarSelect(before token) bool {
	return before.isWord("select") || before.isWord("distinct") || before.isWord("all") ||
		before.isSign(",") || before.isSign(".")
}

// startsFromList reports whether token i is the FROM of a SELECT. The FROM of
// IS DISTINCT FROM only compares two values.
func startsFromList(tokens []token, i int) bool {
	return tokens[i].isWord("from") && !tokenAt(tokens, i-1).isWord("distinct")
}

// fromEnds are the words that end a FROM list on the same bracket level. SQLite
// never reads one of them as a name.
var fromEnds = wordSet(`select where group having order limit union except intersect`)

var compoundWords = []string{"union", "except", "intersect"}

func (w *shapeWalker) word(i int, t token) error {
	top := w.top()
	switch {
	case startsFromList(w.tokens, i):
		top.table = true
	case t.lower == "join":
		top.table = true
	case t.lower == "in" && !w.at(i+1).isSign("("):
		return refuse("IN must be followed by a list or a subquery in brackets")
	case fromEnds[t.lower]:
		top.from = false
		w.shape.compound = w.shape.compound || slices.Contains(compoundWords, t.lower)
	}
	return nil
}

func (w *shapeWalker) checkSize() error {
	if w.top().table {
		return refuse("a table name is missing at the end of the query")
	}
	switch {
	case w.words > maxWords:
		return refuse("the query has more than %d words and values", maxWords)
	case len(w.shape.tables) == 0:
		return refuse("the query must read at least one table")
	case len(w.shape.tables) > maxTables:
		return refuse("the query reads more than %d tables", maxTables)
	}
	return nil
}
