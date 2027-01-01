package executor

import (
	"context"
	"strings"
	"testing"
)

func TestRejectUnapprovedCommand(t *testing.T) {
	if _, err := (System{}).Run(context.Background(), Command("anything")); err == nil {
		t.Fatal("expected rejection")
	}
}

func TestLimitedBuffer(t *testing.T) {
	b := &limitedBuffer{limit: 3}
	n, err := b.Write([]byte("abcdef"))
	if err != nil || n != 6 || b.String() != "abc" || !b.truncated {
		t.Fatalf("unexpected buffer: %d %v %q %v", n, err, b.String(), b.truncated)
	}
	_, _ = b.Write([]byte(strings.Repeat("x", 10)))
	if b.Len() != 3 {
		t.Fatal("buffer exceeded limit")
	}
}
