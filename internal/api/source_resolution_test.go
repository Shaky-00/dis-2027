package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/han-ry19/DIS-reconstruct/internal/api"
	"github.com/han-ry19/DIS-reconstruct/internal/backend"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"github.com/han-ry19/DIS-reconstruct/internal/store"
)

func TestSourceResolutionHTTPAndRecovery(t *testing.T) {
	a := newResourceClient(t, "alice.uid")
	b := newResourceClient(t, "bob.uid")
	c := newResourceClient(t, "carol.uid")
	const alpha = "https://alpha.example/authority"
	const beta = "https://beta.example/delegated-registrar"
	const old = "https://old.example/legacy-binding"
	policy, err := domain.ParseResourcePolicy([]byte(fmt.Sprintf(`{"data_zone":"data.lab.example","bindings":{
		%q:{"actor":"alice.uid","public_key":%q,"source_system":"registry.example"},
		%q:{"actor":"alice.uid","public_key":%q,"source_system":"alpha.example","id_schemes":["catalog","archive"]},
		%q:{"actor":"alice.uid","public_key":%q,"source_system":"beta.example","id_schemes":["catalog"]},
		%q:{"actor":"alice.uid","public_key":%q,"source_system":"old.example"}}}`, aliceBasis, a.public, alpha, a.public, beta, a.public, old, a.public)))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	open := func() (*httptest.Server, func()) {
		t.Helper()
		file, err := store.Open(path, resourceDomain)
		if err != nil {
			t.Fatal(err)
		}
		s := httptest.NewServer(api.NewBackend(backend.Development{Store: file, ResourcePolicy: policy}))
		close := sync.OnceFunc(func() { s.Close(); _ = file.Close() })
		t.Cleanup(close)
		return s, close
	}
	server, close := open()
	for _, client := range []resourceClient{a, b, c} {
		client.legacySubmit(t, server, "identity.register", "source-identity", domain.Parameters{IdentityID: client.actor, Kind: "user", PublicKey: client.public}, 200)
	}
	when := time.Now().Unix()
	primary := domain.SourceKey{SourceSystem: "alpha.example", IDScheme: "catalog", NativeID: "00123"}
	archive := domain.SourceKey{SourceSystem: "alpha.example", IDScheme: "archive", NativeID: "00123"}
	delegated := domain.SourceKey{SourceSystem: "beta.example", IDScheme: "catalog", NativeID: "00123"}
	short := domain.SourceKey{SourceSystem: "alpha.example", IDScheme: "catalog", NativeID: "123"}
	badScheme := domain.SourceKey{SourceSystem: "beta.example", IDScheme: "archive", NativeID: "00123"}
	badSource := domain.SourceKey{SourceSystem: "foreign.example", IDScheme: "catalog", NativeID: "00123"}
	badLegacy := domain.SourceKey{SourceSystem: "old.example", IDScheme: "catalog", NativeID: "00123"}
	claim := func(key domain.SourceKey, ref string) string {
		return fmt.Sprintf(`{"Source_System":%q,"ID_Scheme":%q,"Native_ID":%q,"Confirmation_Ref":%q}`, key.SourceSystem, key.IDScheme, key.NativeID, ref)
	}
	grants := func(keys []domain.SourceKey, audience string) string {
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf(`{"Source_System":%q,"ID_Scheme":%q,"Native_ID":%q,"Audience":[%q]}`, k.SourceSystem, k.IDScheme, k.NativeID, audience))
		}
		return `"Source_Mappings":[` + strings.Join(parts, ",") + `]`
	}
	register := func(id, label string, claims ...string) string {
		t.Helper()
		body := fmt.Sprintf(`{"Request_ID":%q,"Resource_Action":"register","Control_Basis_Ref":%q,"Source_System":"registry.example","Descriptor":{"Object_Type":"dataset","Label":%q,"Source_Identifiers":[%s]}}`, id, aliceBasis, label, strings.Join(claims, ","))
		r := a.change(t, server, body, when)
		r.check(t, 201, id, "")
		return r.body["Data_DOI"].(string)
	}
	change := func(id, action, doi, rev, fields string) string {
		if fields != "" {
			fields = "," + fields
		}
		return fmt.Sprintf(`{"Request_ID":%q,"Resource_Action":%q,"Data_DOI":%q,"Control_Basis_Ref":%q,"Expected_Revision":%q%s}`, id, action, doi, aliceBasis, rev, fields)
	}
	lookup := func(client resourceClient, id string, key domain.SourceKey, signed bool) resourceHTTP {
		t.Helper()
		body := fmt.Sprintf(`{"Request_ID":%q,"Source_System":%q,"ID_Scheme":%q,"Native_ID":%q}`, id, key.SourceSystem, key.IDScheme, key.NativeID)
		if id == "two-visible" || id == "one-visible" {
			t.Logf("POST /object-resolution %s", body)
		}
		return client.sourcePOST(t, server, body, key, id, when, signed)
	}
	sha := register("alias-1", "One", claim(primary, alpha), claim(primary, alpha), claim(badScheme, beta), claim(badSource, alpha), claim(badLegacy, old))
	for i, key := range []domain.SourceKey{badScheme, badSource, badLegacy} {
		id := fmt.Sprintf("unconfirmed-%d", i)
		lookup(a, id, key, true).check(t, 404, id, "not_available")
	}
	view := a.get(t, server, "/objects/"+sha, "owner-claims", when, true)
	if len(view.body["Descriptor"].(map[string]any)["Source_Identifiers"].([]any)) != 5 {
		t.Fatal("unconfirmed declarations were lost")
	}
	a.change(t, server, change("cannot-publish-claim", "publish", sha, "r1", `"Visibility":{"Mode":"public","Descriptor_Fields":["Label"],`+grants([]domain.SourceKey{badSource}, b.actor)+`}`), when).check(t, 403, "cannot-publish-claim", "scope_denied")
	a.change(t, server, change("only-description", "publish", sha, "r1", `"Visibility":{"Mode":"public","Descriptor_Fields":["Label"]}`), when).check(t, 200, "only-description", "")
	b.get(t, server, "/objects/"+sha, "public-doi", when, false).check(t, 200, "public-doi", "")
	lookup(b, "not-mapped", primary, true).check(t, 404, "not-mapped", "not_available")
	lookup(a, "owner-mapped", primary, true).check(t, 200, "owner-mapped", "")
	firstPublish := change("grant-native", "publish", sha, "r2", `"Visibility":{"Mode":"public","Descriptor_Fields":["Label"],`+grants([]domain.SourceKey{primary}, b.actor)+`}`)
	first := a.change(t, server, firstPublish, when)
	first.check(t, 200, "grant-native", "")
	if replay := a.change(t, server, firstPublish, when+1); string(replay.raw) != string(first.raw) {
		t.Fatalf("unstable publish replay: %s", replay.raw)
	}
	lookup(c, "c-no-map", primary, true).check(t, 404, "c-no-map", "not_available")
	lookup(b, "anonymous-no-map", primary, false).check(t, 404, "anonymous-no-map", "not_available")

	other := register("alias-2", "Two", claim(archive, alpha), claim(delegated, beta), claim(short, alpha))
	a.change(t, server, change("other-mappings", "publish", other, "r1", `"Visibility":{"Mode":"restricted","Audience":["bob.uid"],"Descriptor_Fields":["Label"],`+grants([]domain.SourceKey{archive, delegated, short}, b.actor)+`}`), when).check(t, 200, "other-mappings", "")
	for i, key := range []domain.SourceKey{archive, delegated, short} {
		id := fmt.Sprintf("other-%d", i)
		r := lookup(b, id, key, true)
		r.check(t, 200, id, "")
		if r.body["Data_DOI"] != other {
			t.Fatalf("tuple components were mixed: %s", r.raw)
		}
	}
	spelling := primary
	spelling.NativeID += "."
	lookup(b, "no-normalization", spelling, true).check(t, 404, "no-normalization", "not_available")

	third := register("alias-3", "Three", claim(primary, alpha))
	a.change(t, server, change("map-but-hidden-object", "publish", third, "r1", `"Visibility":{"Mode":"restricted","Audience":["carol.uid"],"Descriptor_Fields":["Label"],`+grants([]domain.SourceKey{primary}, b.actor)+`}`), when).check(t, 200, "map-but-hidden-object", "")
	c.get(t, server, "/objects/"+third, "c-can-see-doi", when, true).check(t, 200, "c-can-see-doi", "")
	lookup(c, "c-cannot-see-map", primary, true).check(t, 404, "c-cannot-see-map", "not_available")
	one := lookup(b, "one-visible", primary, true)
	one.check(t, 200, "one-visible", "")
	byDOI := b.get(t, server, "/objects/"+sha, "one-visible", when, true)
	if !reflect.DeepEqual(one.body, byDOI.body) {
		t.Fatalf("both O04 views differ: %s / %s", one.raw, byDOI.raw)
	}
	t.Logf("unique HTTP %d %s", one.status, one.raw)

	a.change(t, server, change("both-visible", "publish", third, "r2", `"Visibility":{"Mode":"restricted","Audience":["bob.uid"],"Descriptor_Fields":["Label"],`+grants([]domain.SourceKey{primary}, b.actor)+`}`), when).check(t, 200, "both-visible", "")
	two := lookup(b, "two-visible", primary, true)
	two.check(t, 200, "two-visible", "")
	candidates, ok := two.body["Candidates"].([]any)
	if !ok || len(candidates) != 2 || len(two.body) != 2 {
		t.Fatalf("unexpected candidate envelope: %s", two.raw)
	}
	want := map[string]bool{sha: true, third: true}
	for _, candidate := range candidates {
		entry := candidate.(map[string]any)
		doi, _ := entry["Data_DOI"].(string)
		if !want[doi] || entry["Source_System"] != primary.SourceSystem || len(entry) != 2 {
			t.Fatalf("unexpected candidate: %s", two.raw)
		}
		delete(want, doi)
	}
	t.Logf("multiple HTTP %d %s", two.status, two.raw)

	a.change(t, server, change("remove-draft-source", "update", sha, "r3", `"Changes":{"Descriptor":{"Source_Identifiers":[]}}`), when).check(t, 200, "remove-draft-source", "")
	if after := lookup(b, "draft-isolated", primary, true); len(after.body["Candidates"].([]any)) != 2 {
		t.Fatalf("draft change affected publication: %s", after.raw)
	}
	a.change(t, server, change("remove-published-source", "withdraw", sha, "r4", ""), when).check(t, 200, "remove-published-source", "")
	close()
	server, _ = open()
	if after := lookup(b, "recovered", primary, true); after.status != 200 || after.body["Data_DOI"] != third || after.body["Candidates"] != nil {
		t.Fatalf("withdrawn mapping recovered or live mapping lost: %s", after.raw)
	}

	discovery := b.get(t, server, "/capabilities?Operation_ID=O04", "directory", when, false)
	discovery.check(t, 200, "directory", "")
	endpoints := discovery.body["Endpoints"].(map[string]any)["O04"]
	wantRoutes := []any{map[string]any{"Method": "GET", "Endpoint_URI": server.URL + "/objects/{id}"}, map[string]any{"Method": "POST", "Endpoint_URI": server.URL + "/object-resolution"}}
	if !reflect.DeepEqual(endpoints, wantRoutes) {
		t.Fatalf("wrong announced routes: %s", discovery.raw)
	}
}

func TestSourceQueryAndVisibilityValidationHTTP(t *testing.T) {
	a := newResourceClient(t, "alice.uid")
	s := httptest.NewServer(api.NewBackend(backend.Development{Store: &inMemoryResourceStore{state: domain.NewState(resourceDomain)}}))
	t.Cleanup(s.Close)
	when := time.Now().Unix()
	for _, row := range []struct{ path, body, id string }{
		{"/object-resolution", `{"Request_ID":"partial","Source_System":"x","Native_ID":"1"}`, "partial"},
		{"/object-resolution", `{"Request_ID":"case","source_system":"x","ID_Scheme":"a","Native_ID":"1"}`, "case"},
		{"/object-resolution", `{"Request_ID":"confused","Source_System":"x","ID_Scheme":"a","Native_ID":"1","Data_DOI":"a.data.example"}`, "confused"},
		{"/resource-changes", `{"Request_ID":"empty-audience","Resource_Action":"publish","Visibility":{"Mode":"public","Audience":[]}}`, "empty-audience"},
		{"/resource-changes", `{"Request_ID":"null-audience","Resource_Action":"publish","Visibility":{"Mode":"public","Audience":null}}`, "null-audience"},
		{"/resource-changes", `{"Request_ID":"missing-audience","Resource_Action":"publish","Visibility":{"Mode":"restricted"}}`, "missing-audience"},
		{"/resource-changes", `{"Request_ID":"empty-restricted","Resource_Action":"publish","Visibility":{"Mode":"restricted","Audience":[]}}`, "empty-restricted"},
	} {
		req, err := http.NewRequest("POST", s.URL+row.path, strings.NewReader(row.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		a.send(t, req).check(t, 400, row.id, "invalid_request")
	}
	key := domain.SourceKey{SourceSystem: "alpha.example", IDScheme: "a", NativeID: "1"}
	wrong := `{"Request_ID":"signature","Source_System":"alpha.example","ID_Scheme":"a","Native_ID":"2"}`
	a.legacySubmit(t, s, "identity.register", "identity", domain.Parameters{IdentityID: a.actor, Kind: "user", PublicKey: a.public}, 200)
	a.sourcePOST(t, s, wrong, key, "signature", when, true).check(t, 401, "signature", "authentication_required")
	var v domain.Visibility
	if json.Unmarshal([]byte(`{"Mode":"public","Audience":[]}`), &v) == nil {
		t.Fatal("direct decoder accepted an explicit public audience")
	}
}

func (c resourceClient) sourcePOST(t *testing.T, server *httptest.Server, body string, key domain.SourceKey, id string, now int64, sign bool) resourceHTTP {
	t.Helper()
	r, err := http.NewRequest("POST", server.URL+"/object-resolution", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	if sign {
		setResourceHeaders(r, c.signed(t, domain.ResourceResolveSource, id, domain.Parameters{Source: &key}, now))
	}
	return c.send(t, r)
}
