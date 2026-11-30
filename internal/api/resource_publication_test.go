package api_test

import (
	"encoding/base64"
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
	"github.com/han-ry19/DIS-reconstruct/internal/dns"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"github.com/han-ry19/DIS-reconstruct/internal/store"
)

func TestPublicationLifecycleThroughHTTPAndRestart(t *testing.T) {
	a := newResourceClient(t, "alice.uid")
	b := newResourceClient(t, "bob.uid")
	c := newResourceClient(t, "carol.uid")
	path := filepath.Join(t.TempDir(), "state.json")
	policy := &domain.ResourcePolicy{DataZone: "data.lab.example", Bindings: map[string]domain.ControlBinding{
		aliceBasis: {Actor: a.actor, PublicKey: a.public, SourceSystem: "registry.example"},
	}}
	open := func() (*httptest.Server, *store.File, func()) {
		t.Helper()
		file, err := store.Open(path, resourceDomain)
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewServer(api.NewBackend(backend.Development{Store: file, ResourcePolicy: policy}))
		close := sync.OnceFunc(func() { server.Close(); _ = file.Close() })
		t.Cleanup(close)
		return server, file, close
	}
	server, file, close := open()
	for _, member := range []resourceClient{a, b, c} {
		member.legacySubmit(t, server, "identity.register", "join-directory", domain.Parameters{IdentityID: member.actor, Kind: "user", PublicKey: member.public}, 200)
	}
	legacy := "e50021a0-bd86-4273-9cfe-c0ffeed3dcaf.data"
	a.legacySubmit(t, server, "data.register", "legacy-entry", domain.Parameters{DataID: legacy, Address: "https://legacy.example/object", DataSignature: base64.StdEncoding.EncodeToString(make([]byte, 64)), Profile: &domain.DataProfile{Label: "Legacy"}}, 200)
	now := time.Now().Unix()
	registered := a.change(t, server, `{"Request_ID":"reg-pub","Resource_Action":"register","Control_Basis_Ref":"`+aliceBasis+`","Source_System":"registry.example","Descriptor":{"Object_Type":"dataset","Label":"First draft","Controller_DOI":"alice.uid","DLR":[{"Endpoint_URI":"https://private.example/store","Endpoint_Purpose":"access"}]}}`, now)
	registered.check(t, 201, "reg-pub", "")
	doi := registered.body["Data_DOI"].(string)
	objectPath := "/objects/" + doi
	change := func(id, action, rev, fields string) string {
		extra := ""
		if fields != "" {
			extra = "," + fields
		}
		return fmt.Sprintf(`{"Request_ID":%q,"Resource_Action":%q,"Data_DOI":%q,"Control_Basis_Ref":%q,"Expected_Revision":%q%s}`, id, action, doi, aliceBasis, rev, extra)
	}
	visible := func(client resourceClient, id string, signed bool, fields map[string]any) resourceHTTP {
		t.Helper()
		res := client.get(t, server, objectPath, id, now, signed)
		res.check(t, 200, id, "")
		want := map[string]any{"Request_ID": id, "Data_DOI": doi, "Descriptor": fields}
		if !reflect.DeepEqual(res.body, want) || res.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("wrong audience view: %s", res.raw)
		}
		return res
	}
	owner := func(id, rev, state, published, label string) map[string]any {
		t.Helper()
		res := a.get(t, server, objectPath, id, now, true)
		res.check(t, 200, id, "")
		descriptor := res.body["Descriptor"].(map[string]any)
		if res.body["Source_System"] != "registry.example" || res.body["Registration_State"] != "registered" || res.body["Publication_State"] != state || res.body["Revision"] != rev || descriptor["Label"] != label || descriptor["DLR"] == nil ||
			(published != "" && res.body["Published_Revision"] != published) || (published == "" && res.body["Published_Revision"] != nil) || res.body["Control_Basis_Ref"] != nil || res.body["Audience"] != nil {
			t.Fatalf("wrong owner view: %s", res.raw)
		}
		return descriptor
	}
	hidden := func(client resourceClient, id string, signed bool) {
		t.Helper()
		res := client.get(t, server, objectPath, id, now, signed)
		res.check(t, 404, id, "not_available")
	}
	checkProjection := func(phase string) {
		t.Helper()
		view, err := file.View()
		if err != nil {
			t.Fatal(err)
		}
		zones, err := dns.Project(view)
		if err != nil {
			t.Fatal(err)
		}
		var legacyCount int
		for _, records := range zones {
			for _, rr := range records {
				if strings.Contains(rr.String(), doi) || strings.Contains(rr.String(), "private.example/store") {
					t.Fatalf("%s leaked via DNS: %s", phase, rr)
				}
				if strings.Contains(rr.Header().Name, legacy) {
					legacyCount++
				}
			}
		}
		if legacyCount != 3 {
			t.Fatalf("%s lost legacy records: %d", phase, legacyCount)
		}
		if res := b.get(t, server, "/legacy/data/"+doi, "legacy-gap", now, false); res.status != 404 {
			t.Fatalf("%s exposed through v1: %s", phase, res.raw)
		}
		if res := b.get(t, server, "/legacy/data/"+legacy, "legacy-ok", now, false); res.status != 200 || res.body["address"] != "https://legacy.example/object" {
			t.Fatalf("%s changed legacy view: %s", phase, res.raw)
		}
	}
	owner("owner-r1", "r1", "unpublished", "", "First draft")
	hidden(b, "before-publish-b", true)
	hidden(c, "before-publish-c", true)
	const labelOnly = `"Visibility":{"Mode":"restricted","Audience":["BOB.UID."],"Descriptor_Fields":["Label"]}`
	pub := change("publish-1", "publish", "r1", labelOnly)
	b.change(t, server, pub, now).check(t, 403, "publish-1", "scope_denied")
	c.change(t, server, change("steal-withdraw", "withdraw", "r1", ""), now).check(t, 403, "steal-withdraw", "scope_denied")
	a.change(t, server, change("missing-visibility", "publish", "r1", ""), now).check(t, 400, "missing-visibility", "invalid_request")
	a.change(t, server, change("no-fields", "publish", "r1", `"Visibility":{"Mode":"public"}`), now).check(t, 400, "no-fields", "invalid_request")
	a.change(t, server, change("unknown-audience", "publish", "r1", strings.Replace(labelOnly, "BOB.UID.", "group.example", 1)), now).check(t, 400, "unknown-audience", "unsupported_constraint")
	a.change(t, server, change("group-mode", "publish", "r1", strings.Replace(labelOnly, "restricted", "group", 1)), now).check(t, 400, "group-mode", "unsupported_constraint")
	a.change(t, server, change("private-field", "publish", "r1", strings.Replace(labelOnly, "Label", "DLR", 1)), now).check(t, 400, "private-field", "unsupported_constraint")
	first := a.change(t, server, pub, now)
	first.check(t, 200, "publish-1", "")
	if first.body["Revision"] != "r2" || first.body["Published_Revision"] != "r1" || first.body["Publication_State"] != "published" {
		t.Fatalf("wrong publication receipt: %s", first.raw)
	}
	t.Logf("A publish restricted HTTP %d %s", first.status, first.raw)
	owner("owner-r2", "r2", "published", "r1", "First draft")
	gotB := visible(b, "b-first", true, map[string]any{"Label": "First draft"})
	t.Logf("B resolve restricted HTTP %d %s", gotB.status, gotB.raw)
	b.legacySubmit(t, server, "authorization.request", "directory-is-not-grant", domain.Parameters{
		DataID: doi, Recipient: b.actor, Permissions: []string{"Read"}, ExpiresAt: now + 600,
	}, 404)
	hidden(c, "c-first", true)
	hidden(c, "anonymous-first", false)
	checkProjection("restricted")

	edit := change("edit-private", "update", "r2", `"Changes":{"Descriptor":{"Label":"Second draft","Registration_Data":{"Private_Note":"A only"}},"Visibility":{"Mode":"restricted","Audience":["carol.uid"]}}`)
	a.change(t, server, edit, now).check(t, 200, "edit-private", "")
	if d := owner("owner-r3", "r3", "published", "r1", "Second draft"); d["Registration_Data"].(map[string]any)["Private_Note"] != "A only" {
		t.Fatal("draft-only field missing")
	}
	visible(b, "b-after-edit", true, map[string]any{"Label": "First draft"})
	hidden(c, "c-draft-audience", true)
	a.change(t, server, change("old-revision", "publish", "r2", labelOnly), now).check(t, 409, "old-revision", "revision_conflict")
	second := a.change(t, server, change("publish-2", "publish", "r3", strings.Replace(labelOnly, `["Label"]`, `["Object_Type","Label"]`, 1)), now)
	second.check(t, 200, "publish-2", "")
	secondFields := map[string]any{"Object_Type": "dataset", "Label": "Second draft"}
	visible(b, "b-second", true, secondFields)
	hidden(c, "c-second", true)

	close()
	server, file, close = open()
	visible(b, "b-after-reopen", true, secondFields)
	owner("owner-after-reopen", "r4", "published", "r3", "Second draft")
	// One publish and one update compete on r4. The losing operation cannot touch the live snapshot.
	requests := []*http.Request{
		a.changeRequest(t, server, change("race-publish", "publish", "r4", labelOnly), now),
		a.changeRequest(t, server, change("race-edit", "update", "r4", `"Changes":{"Descriptor":{"Label":"Race draft"}}`), now),
	}
	type raceResult struct {
		index    int
		response resourceHTTP
		err      error
	}
	results := make(chan raceResult, 2)
	for i, req := range requests {
		go func(i int, req *http.Request) {
			r, err := readResourceHTTP(a.client, req)
			results <- raceResult{i, r, err}
		}(i, req)
	}
	winner := -1
	for range requests {
		res := <-results
		if res.err != nil {
			t.Fatal(res.err)
		}
		id := []string{"race-publish", "race-edit"}[res.index]
		if res.response.status == 200 {
			if winner >= 0 || res.response.body["Revision"] != "r5" {
				t.Fatalf("unexpected race outcome: %s", res.response.raw)
			}
			winner = res.index
			res.response.check(t, 200, id, "")
		} else {
			res.response.check(t, 409, id, "revision_conflict")
		}
	}
	if winner < 0 {
		t.Fatal("no race winner")
	}
	winnerFields, currentLabel, publishedRev := secondFields, "Race draft", "r3"
	if winner == 0 {
		winnerFields, currentLabel, publishedRev = map[string]any{"Label": "Second draft"}, "Second draft", "r4"
	}
	a.change(t, server, change("stale-withdraw", "withdraw", "r4", ""), now).check(t, 409, "stale-withdraw", "revision_conflict")
	visible(b, "b-after-race", true, winnerFields)
	owner("owner-after-race", "r5", "published", publishedRev, currentLabel)
	withdraw := change("withdraw-1", "withdraw", "r5", "")
	b.change(t, server, withdraw, now).check(t, 403, "withdraw-1", "scope_denied")
	removed := a.change(t, server, withdraw, now)
	removed.check(t, 200, "withdraw-1", "")
	if removed.body["Revision"] != "r6" || removed.body["Publication_State"] != "withdrawn" || removed.body["Published_Revision"] != nil || removed.body["Registration_State"] != "registered" {
		t.Fatalf("bad withdrawal: %s", removed.raw)
	}
	t.Logf("A withdraw HTTP %d %s", removed.status, removed.raw)
	hidden(b, "b-withdrawn", true)
	hidden(c, "c-withdrawn", true)
	owner("owner-withdrawn", "r6", "withdrawn", "", currentLabel)
	close()
	server, file, _ = open()
	replay := a.change(t, server, pub, now+1)
	replay.check(t, 200, "publish-1", "")
	if string(replay.raw) != string(first.raw) {
		t.Fatalf("historical receipt changed: %s", replay.raw)
	}
	hidden(b, "b-after-replay", true)
	owner("owner-after-replay", "r6", "withdrawn", "", currentLabel)
	a.change(t, server, change("edit-after-withdraw", "update", "r6", `"Changes":{"Descriptor":{"Label":"After withdrawal"}}`), now).check(t, 200, "edit-after-withdraw", "")
	owner("owner-r7", "r7", "withdrawn", "", "After withdrawal")

	public := a.change(t, server, change("publish-public", "publish", "r7", `"Visibility":{"Mode":"public","Descriptor_Fields":["Object_Type"]}`), now)
	public.check(t, 200, "publish-public", "")
	pubFields := map[string]any{"Object_Type": "dataset"}
	anon := visible(b, "anonymous-public", false, pubFields)
	t.Logf("anonymous resolve public HTTP %d %s", anon.status, anon.raw)
	visible(b, "b-public", true, pubFields)
	visible(c, "c-public", true, pubFields)
	owner("owner-public", "r8", "published", "r7", "After withdrawal")
	checkProjection("public directory only")
}
