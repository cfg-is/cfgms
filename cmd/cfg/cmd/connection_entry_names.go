// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// reservedConnectionPrefix marks the signing key name of a connection whose own name
// would otherwise read as an authenticator's: signing-key._connection.<connection>.
// A DNS host name has no underscore, so no name derived from a URL host starts with it.
const reservedConnectionPrefix = "_connection."

// shortEntryName matches the Windows 8.3 short names (after foldEntryName) that a file
// named authenticator.<name>.enc or signing-key*.enc can also answer to: the first two or
// more letters, or two letters and a hash, then ~ and a number.
var shortEntryName = regexp.MustCompile(`^(au|si)[^.]{0,4}~[0-9]+$`)

// foldEntryName returns name as a file system may compare it: lower case, U+017F and
// U+212A as the ASCII letters they case-fold to, and no invisible characters. Each
// credential is a file named after it, and some file systems ignore case or invisible
// characters, so names that can be one file must compare equal.
func foldEntryName(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point) {
			return -1
		}
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f <= unicode.MaxASCII {
				return unicode.ToLower(f)
			}
		}
		return unicode.ToLower(r)
	}, name)
}

// connectionSigningKeyName derives the signing key name of a connection. It never equals
// an authenticator's signing key name, and differs for connections whose names differ.
func connectionSigningKeyName(connection string) string {
	folded := foldEntryName(connection)
	if strings.HasPrefix(folded, authenticatorCredentialPrefix) || strings.HasPrefix(folded, reservedConnectionPrefix) {
		return signingKeyPrefix + reservedConnectionPrefix + connection
	}
	return signingKeyPrefix + connection
}

// bundleConnectionName returns the name a connection and its admin bundle are stored
// under: given, else the host of controllerURL. The bundle's credential store entry is
// the bare connection name, so a name that is a signing key's or an authenticator's
// entry is refused: storing the bundle would overwrite that entry.
func bundleConnectionName(given, controllerURL string) (string, error) {
	name := given
	if name == "" {
		name = deriveConnectionName(controllerURL)
	}
	folded := foldEntryName(name)
	if folded == signingCredentialName ||
		strings.HasPrefix(folded, signingKeyPrefix) ||
		strings.HasPrefix(folded, authenticatorCredentialPrefix) ||
		shortEntryName.MatchString(folded) {
		return "", fmt.Errorf("connection name %q is reserved: cfg stores signing keys under %s and %s<name>, and authenticators under %s<name>; "+
			"give the connection another name with --name <other>",
			name, signingCredentialName, signingKeyPrefix, authenticatorCredentialPrefix)
	}
	return name, nil
}
