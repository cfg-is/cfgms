// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"regexp"
	"strings"
)

// keepsText holds the functions that return a number or one of their arguments. Any
// other function could build the name of a device file from harmless parts.
var keepsText = wordSet(`
	count sum total avg min max abs round length instr coalesce ifnull nullif iif typeof`)

var (
	// deviceName finds a folder dev or proc in a path or in a YARA rule that names a path.
	// The links in /proc of a process can lead to the device files that it has open.
	deviceName = regexp.MustCompile(`(^|[^a-z0-9_.-])(dev|proc)/`)
	// diskName matches the whole name of a disk, in lower case.
	diskName = regexp.MustCompile(`^/dev/(r?disk[0-9]+(s[0-9]+)*|(s|h|v|xv)d[a-z]+[0-9]*|nvme[0-9]+n[0-9]+(p[0-9]+)?|mmcblk[0-9]+(p[0-9]+)?|(md|loop|nbd)[0-9]+(p[0-9]+)?|(dm-|sr)[0-9]+|disk/by-[a-z]+/[a-z0-9_.:+=@-]+|mapper/[a-z0-9_.+=@-]+)$`)
)

// checkOpens runs the rules for a query over a table with the Opens mark. Each text of
// the query is checked by itself, so no text may come from another place: not from
// another table, not from ||, and not from a function that builds one. A pattern after LIKE
// is no way around: there yara_file takes only regular files, and the other tables do not
// read LIKE.
func checkOpens(tokens []token, shape shape, names tableNames) error {
	if names.kind == opensNothing {
		return nil
	}
	if len(shape.tables) != 1 {
		return refuse("the table %s must be the only table of a query and stand in it once", show(names.opens))
	}
	for i, t := range tokens {
		switch {
		case t.isSign("||"):
			return refuse("|| is not allowed with the table %s; write each text in one piece", show(names.opens))
		case buildsText(t) && tokenAt(tokens, i+1).isSign("("):
			return refuse("the function %s is not allowed with the table %s", show(t.raw), show(names.opens))
		case t.kind == tokenText && namesDevice(t.lower, names.kind):
			return refuse("with the table %s no text may name a file in a folder dev or proc%s", show(names.opens), exceptDisks(names.kind))
		}
	}
	return nil
}

// buildsText reports whether t is the name of a function that can return a new text.
func buildsText(t token) bool {
	return t.kind == tokenWord && allowedFunctions[t.lower] && !keepsText[t.lower]
}

func namesDevice(text string, kind openedFile) bool {
	if !deviceName.MatchString(text) {
		return false
	}
	return kind != opensDisk || !diskName.MatchString(text) || text == "/dev/mapper/control" || strings.Contains(text, "..")
}

func exceptDisks(kind openedFile) string {
	if kind == opensDisk {
		return ", except a disk such as /dev/sda"
	}
	return ""
}
