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
	applicationID := strings.Repeat("c", 64)
	state.Applications = map[string]ApplicationRecord{applicationID: {
		Ref:   "https://dis.lab.example/authorization-requests/" + applicationID,
		State: AuthorizationApproved, GrantID: childID, Input: ApplicationInput{DU: child.DU},
	}}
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
	checkStatus := func(t *testing.T, asOf time.Time, want string, scopeFields []string) {
		t.Helper()
		query := Request{Domain: state.Domain, Actor: child.DU, RequestID: "status",
			Timestamp: asOf.Unix(), Operation: ReadGrant, Parameters: Parameters{RecordID: childID}}
		if err := Sign(&query, key); err != nil {
			t.Fatal(err)
		}
		grant, err := LookupDirect(state, query, asOf, &DirectPolicy{})
		if err != nil || grant.GrantState != want || grant.StatusSource != child.Ref ||
			grant.AsOf != timestamp(asOf) || grant.EffectiveAt != child.EffectiveAt {
			t.Fatalf("wrong grant status: %+v, %v", grant, err)
		}
		if (scopeFields == nil && grant.EffectiveScope != nil) ||
			(scopeFields != nil && (grant.EffectiveScope == nil || !slices.Equal(grant.EffectiveScope.Fields, scopeFields))) {
			t.Fatalf("wrong advisory scope: %+v", grant.EffectiveScope)
		}
		query.Operation, query.Parameters.RecordID = ReadApplication, applicationID
		if err := Sign(&query, key); err != nil {
			t.Fatal(err)
		}
		app, err := LookupDirect(state, query, asOf, &DirectPolicy{})
		if err != nil || app.GrantState != grant.GrantState || app.GrantRef != child.Ref {
			t.Fatalf("application and grant report different states: %+v, %v", app, err)
		}
	}
	checkStatus(t, now, "active", []string{"label"})
	if got, err := AuthorizeDataAccess(state, request, now); err != nil || !slices.Equal(got, []string{"label"}) {
		t.Fatalf("partial upstream projection: %v, %v", got, err)
	}
	request.Parameters.DataAccess.Scope = &DataAccessScope{Fields: []string{"label"}}
	if err := Sign(&request, key); err != nil {
		t.Fatal(err)
	}
	if got, err := AuthorizeDataAccess(state, request, now); err != nil || !slices.Equal(got, []string{"label"}) {
		t.Fatalf("request inside the narrowed scope: %v, %v", got, err)
	}
	request.Parameters.DataAccess.Scope = nil
	if err := Sign(&request, key); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		change    func(StoredGrant) StoredGrant
		accessErr error
	}{
		{"parent revoked", func(g StoredGrant) StoredGrant { g.Revoked = true; return g }, ErrGrantRevoked},
		{"parent expired", func(g StoredGrant) StoredGrant { g.ValidUntil = timestamp(now); return g }, ErrScopeDenied},
		{"parent unverifiable", func(g StoredGrant) StoredGrant { g.IssuerDOI = "other.lab.example"; return g }, ErrDirectUnavailable},
		{"legacy parent", func(g StoredGrant) StoredGrant { g.DelegableScope = nil; return g }, ErrScopeDenied},
		{"disjoint bounded fields", func(g StoredGrant) StoredGrant {
			scope := *g.DelegableScope
			scope.Fields = []string{"internal_note"}
			g.DelegableScope = &scope
			return g
		}, ErrScopeDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state.Grants[id] = tc.change(parent)
			checkStatus(t, now, "active", nil)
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
	checkStatus(t, changed, "active", nil)
	if fields, err := AuthorizeDataAccess(state, request, changed); len(fields) != 0 || !errors.Is(err, ErrScopeDenied) {
		t.Fatalf("replay with an empty delegated scope: %v, %v", fields, err)
	}
	if got, err := effectiveGrantScope(state, parent, changed); err != nil || len(got.Fields) != 2 {
		t.Fatalf("removing delegation affected direct use: %+v, %v", got, err)
	}
	child.Revoked = true
	state.Grants[childID] = child
	checkStatus(t, changed, "revoked", nil)
	if fields, err := AuthorizeDataAccess(state, request, changed); len(fields) != 0 || !errors.Is(err, ErrGrantRevoked) {
		t.Fatalf("explicitly revoked child allowed release: %v, %v", fields, err)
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
