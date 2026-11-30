package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDelegatedGrantUsesCurrentParent(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	id := strings.Repeat("a", 64)
	ref := "https://dis.lab.example/grants/" + id
	parent := StoredGrant{Ref: ref, EffectiveAt: timestamp(now), GrantRecord: GrantRecord{
		IssuerDOI: "dis.lab.example", GrantSpec: GrantSpec{DataDOI: "one.data.example", DU: "bob.uid",
			Scope: AuthorizationScope{Actions: []string{"read"}, Fields: []string{"label", "category"}},
			DelegableScope: &AuthorizationScope{Actions: []string{"read"}, Fields: []string{"label"},
				Executors: []string{"carol.uid"}, Recipients: []string{"carol.uid"}},
		},
	}}
	child := StoredGrant{EffectiveAt: timestamp(now), GrantRecord: GrantRecord{
		ParentRef: ref, DeciderDOI: "bob.uid", IssuerDOI: "dis.lab.example", DecisionBasis: ref,
		GrantSpec: GrantSpec{DataDOI: "one.data.example", DU: "carol.uid", Executor: "carol.uid", Recipient: "carol.uid",
			Scope: AuthorizationScope{Actions: []string{"read"}, Fields: []string{"label", "category"}}},
	}}
	state := NewState("test")
	childID := strings.Repeat("b", 64)
	child.Ref = "https://dis.lab.example/grants/" + childID
	state.Grants = map[string]StoredGrant{id: parent, childID: child}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	state.Identities[child.DU] = Identity{ID: child.DU, PublicKey: base64.StdEncoding.EncodeToString(pub)}
	state.Data[child.DataDOI] = DataIdentifier{ID: child.DataDOI, Resource: &Resource{}}
	request := Request{Domain: state.Domain, Operation: AccessData, Actor: child.DU, RequestID: "child-read",
		Timestamp: now.Unix(), Parameters: Parameters{DataAccess: &DataAccessInput{
			DataDOI: child.DataDOI, Action: "read", Executor: child.DU, Recipient: child.DU, GrantRef: child.Ref,
		}}}
	if err := Sign(&request, key); err != nil {
		t.Fatal(err)
	}
	current := effectiveGrant(state, child, now)
	if current.State != "active" || !slices.Equal(current.Scope.Fields, []string{"label"}) {
		t.Fatalf("partial upstream scope: %+v", current)
	}
	if got, err := AuthorizeDataAccess(state, request, now); err != nil || !slices.Equal(got, []string{"label"}) {
		t.Fatalf("partial upstream projection: %v, %v", got, err)
	}
	for _, tc := range []struct {
		name, want string
		change     func(StoredGrant) StoredGrant
		accessErr  error
	}{
		{"parent revoked", "revoked", func(g StoredGrant) StoredGrant { g.Revoked = true; return g }, ErrGrantRevoked},
		{"parent expired", "expired", func(g StoredGrant) StoredGrant { g.ValidUntil = timestamp(now); return g }, ErrScopeDenied},
		{"parent unverifiable", "unknown", func(g StoredGrant) StoredGrant { g.IssuerDOI = "other.lab.example"; return g }, ErrDirectUnavailable},
		{"legacy parent", "revoked", func(g StoredGrant) StoredGrant { g.DelegableScope = nil; return g }, ErrGrantRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state.Grants[id] = tc.change(parent)
			if got := effectiveGrant(state, child, now).State; got != tc.want {
				t.Fatalf("state=%q want %q", got, tc.want)
			}
			if fields, err := AuthorizeDataAccess(state, request, now); len(fields) != 0 || !errors.Is(err, tc.accessErr) {
				t.Fatalf("invalid parent allowed release: %v, %v", fields, err)
			}
		})
	}
	changed := now.Add(time.Minute)
	if err := narrowGrant(&parent, &GrantChangeInput{DelegableScope: &AuthorizationScope{Actions: []string{}}}); err != nil {
		t.Fatal(err)
	}
	parent.EffectiveAt = timestamp(changed)
	state.Grants[id] = parent
	if got := effectiveGrant(state, child, changed); got.State != "revoked" || got.EffectiveAt != parent.EffectiveAt {
		t.Fatalf("subgrant still valid after delegation removal: %+v", got)
	}
	if got := effectiveGrant(state, parent, changed); got.State != "active" || len(got.Scope.Fields) != 2 {
		t.Fatalf("removing delegation affected direct use: %+v", got)
	}
}

func TestApprovalCannotExpandRequestedDelegation(t *testing.T) {
	delegable := AuthorizationScope{Actions: []string{"read"}, Fields: []string{"label"},
		Executors: []string{"carol.uid"}, Recipients: []string{"carol.uid"}}
	app := ApplicationInput{DataDOI: "one.data.example", DU: "bob.uid", Executor: "bob.uid", Recipient: "bob.uid",
		Scope:   AuthorizationScope{Actions: []string{"read"}, Fields: []string{"label", "category"}},
		Context: UseContext{Purpose: "review"}}
	spec := GrantSpec{DataDOI: app.DataDOI, DU: app.DU, Executor: app.Executor, Recipient: app.Recipient,
		Scope: app.Scope, Context: &app.Context, DelegableScope: &delegable}
	if withinApplication(spec, time.Time{}, app) {
		t.Fatal("a request without delegated scope gained delegation")
	}
	app.DelegableScope = &delegable
	if !withinApplication(spec, time.Time{}, app) {
		t.Fatal("an exact delegated scope was rejected")
	}
	wider := delegable
	wider.Fields = nil
	spec.DelegableScope = &wider
	if withinApplication(spec, time.Time{}, app) {
		t.Fatal("omitting the bounded fields broadened the delegated scope")
	}
}
