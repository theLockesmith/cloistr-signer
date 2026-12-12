// Package shorten cuts identifiers down for logs and labels. Use it instead of
// slicing them.
package shorten

// ID returns the first 16 bytes of s followed by "...", or s when it is no longer
// than that.
func ID(s string) string {
	if len(s) <= 16 {
		return s
	}
	return s[:16] + "..."
}

// Tail returns at most the last n bytes of s.
func Tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// To returns at most the first n bytes of s.
func To(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
