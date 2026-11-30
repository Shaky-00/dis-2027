package domain

import (
	"testing"
	"time"
)

func TestDirectGrantExpiresAtDeadline(t *testing.T) {
	deadline := time.Date(2026, time.November, 30, 10, 0, 0, 0, time.UTC)
	grant := StoredGrant{GrantRecord: GrantRecord{GrantSpec: GrantSpec{ValidUntil: timestamp(deadline)}}}
	if got := grant.state(deadline.Add(-time.Nanosecond)); got != "active" {
		t.Fatalf("state before deadline = %q", got)
	}
	if got := grant.state(deadline); got != "expired" {
		t.Fatalf("state at deadline = %q", got)
	}
}
