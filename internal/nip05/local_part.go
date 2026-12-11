package nip05

import "strings"

// RootName answers for a whole domain rather than one person ("_@example.com" is
// shown as "example.com"), so no user's key may have it.
const RootName = "_"

// ReservedNameError is the answer to a request for a key name that IsReserved.
const ReservedNameError = `the key name "_" is reserved for the signer itself; choose another name`

// LocalPart is the name a key is looked up by: lowercase, spaces as hyphens.
func LocalPart(keyName string) string {
	return strings.ToLower(strings.ReplaceAll(keyName, " ", "-"))
}

// IsReserved reports whether a key name would be looked up as RootName.
func IsReserved(keyName string) bool {
	return LocalPart(keyName) == RootName
}
