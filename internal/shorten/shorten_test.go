package shorten

import "testing"

func TestShorten(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{ID(""), ""}, {ID("abc"), "abc"}, {ID("0123456789abcdef"), "0123456789abcdef"}, {ID("0123456789abcdefX"), "0123456789abcdef..."},
		{To("abc", 8), "abc"}, {To("0123456789", 8), "01234567"},
		{Tail("abc", 8), "abc"}, {Tail("0123456789", 8), "23456789"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}
