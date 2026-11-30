package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/han-ry19/DIS-reconstruct/internal/api"
	"github.com/han-ry19/DIS-reconstruct/internal/backend"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"github.com/han-ry19/DIS-reconstruct/internal/opa"
)

func TestResourceSearchVisibilityAndCursor(t *testing.T) {
	b := newResourceClient(t, "bob.uid")
	state := domain.NewState(resourceDomain)
	state.Identities[b.actor] = domain.Identity{ID: b.actor, PublicKey: b.public, Kind: "user"}
	public := domain.Descriptor{"Label": json.RawMessage(`"Public keyword"`), "Object_Type": json.RawMessage(`"dataset"`)}
	private := domain.Descriptor{"Label": json.RawMessage(`"Unpublished draft"`), "Field_Descriptions": json.RawMessage(`{"internal_note":"private-needle"}`)}
	for i := 0; i < 23; i++ {
		id := fmt.Sprintf("data-%02d.data.lab.example", i)
		publication := &domain.Publication{Descriptor: public, Visibility: domain.Visibility{Mode: "restricted", Audience: []string{b.actor}}}
		if i == 0 {
			publication.Visibility.Audience = []string{"carol.uid"}
		}
		state.Data[id] = domain.DataIdentifier{ID: id, OwnerID: "alice.uid", Resource: &domain.Resource{Descriptor: private, Publication: publication}}
	}
	server := httptest.NewServer(api.NewBackend(backend.Development{Store: &inMemoryResourceStore{state: state},
		ResourcePolicy: &domain.ResourcePolicy{DataZone: "data.lab.example", Bindings: map[string]domain.ControlBinding{aliceBasis: {Actor: "alice.uid"}}}}))
	defer server.Close()
	search := func(id, text, cursor, suffix string) resourceHTTP {
		raw := fmt.Sprintf(`{"Request_ID":%q,"Search_Range":"data.lab.example","Data_Description":%q,"Cursor":%q%s}`, id, text, cursor, suffix)
		return directPost(t, server, b, "/resource-search", domain.SearchResources, id, raw, "search")
	}
	first := search("first", "public", "", `,"Filters":{"Object_Type":"dataset"}`)
	checkDirect(t, first, 200, "first", "O05", "")
	items := first.body["Candidates"].([]any)
	if len(items) != 20 || items[0].(map[string]any)["Data_DOI"] != "data-01.data.lab.example" ||
		items[0].(map[string]any)["Match_Basis"] != "text:Label, attribute:Object_Type" {
		t.Fatalf("unexpected public page: %s", first.raw)
	}
	cursor, _ := first.body["Next_Cursor"].(string)
	second := search("second", "public", cursor, `,"Filters":{"Object_Type":"dataset"}`)
	checkDirect(t, second, 200, "second", "O05", "")
	if len(second.body["Candidates"].([]any)) != 2 || second.body["Next_Cursor"] != nil {
		t.Fatalf("unexpected second page: %s", second.raw)
	}
	hidden := search("private", "private-needle", "", "")
	checkDirect(t, hidden, 200, "private", "O05", "")
	if items, ok := hidden.body["Candidates"].([]any); !ok || len(items) != 0 || hidden.body["Next_Cursor"] != nil {
		t.Fatalf("private match leaked: %s", hidden.raw)
	}
	checkDirect(t, search("bound", "private-needle", cursor, ""), 400, "bound", "O05", "invalid_request")
	checkDirect(t, search("related", "", "", `,"Related_Object":{"Data_DOI":"data-01.data.lab.example"}`), 400, "related", "O05", "unsupported_constraint")
}

func TestGrantRequiresCurrentOPAResult(t *testing.T) {
	a := newResourceClient(t, "alice.uid")
	b := newResourceClient(t, "bob.uid")
	state := &inMemoryResourceStore{state: domain.NewState(resourceDomain)}
	ref := "https://policy.dev.example/dis/labels/v1"
	var block atomic.Bool
	begun, resume := make(chan struct{}), make(chan struct{})
	engineAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Input domain.GrantPolicyInput `json:"input"`
		}
		if r.URL.Path != "/v1/data/dis/label_v1" || json.NewDecoder(r.Body).Decode(&body) != nil ||
			body.Input.Decider.DOI != a.actor || body.Input.Subject.DOI != b.actor {
			t.Error("OPA received unexpected decision input")
			http.Error(w, "bad input", 400)
			return
		}
		if block.Swap(false) {
			close(begun)
			select {
			case <-resume:
			case <-r.Context().Done():
				return
			}
		}
		fmt.Fprintf(w, `{"result":{"version":"v1","allow":%t}}`, len(body.Input.Grant.Scope.Fields) == 1)
	}))
	defer engineAPI.Close()
	rules, err := opa.New([]byte(fmt.Sprintf(`{"base_url":%q,"rules":{%q:{"version":"v1","decision_path":"/v1/data/dis/label_v1"}}}`, engineAPI.URL, ref)))
	if err != nil {
		t.Fatal(err)
	}
	direct, err := domain.ParseDirectPolicy([]byte(fmt.Sprintf(`{"reference_base":%q,"signing_basis_ref":%q}`, directBase, signingBasis)), directService)
	if err != nil {
		t.Fatal(err)
	}
	resources := &domain.ResourcePolicy{DataZone: "data.lab.example", Bindings: map[string]domain.ControlBinding{
		aliceBasis: {Actor: a.actor, PublicKey: a.public, SourceSystem: "registry.example"},
	}}
	server := httptest.NewServer(api.NewBackend(backend.Development{
		Store: state, ResourcePolicy: resources, DirectPolicy: direct, RuleEngine: rules,
	}))
	defer server.Close()
	for _, client := range []resourceClient{a, b} {
		client.legacySubmit(t, server, "identity.register", "identity",
			domain.Parameters{IdentityID: client.actor, PublicKey: client.public, Kind: "user"}, 200)
	}
	registered := a.change(t, server, `{"Request_ID":"reg","Resource_Action":"register","Control_Basis_Ref":"`+aliceBasis+`","Source_System":"registry.example","Descriptor":{"Object_Type":"dataset"}}`, time.Now().Unix())
	registered.check(t, 201, "reg", "")
	doi := registered.body["Data_DOI"].(string)
	change := func(client resourceClient, id string) resourceHTTP {
		body := fmt.Sprintf(`{"Request_ID":%q,"Data_DOI":%q,"Management_Basis_Ref":%q,"Effective_At":%q,"Rule_Ref":%q}`,
			id, doi, aliceBasis, time.Now().Add(-time.Second).Format(time.RFC3339), ref)
		return directPost(t, server, client, "/policy-changes", domain.ChangePolicy, id, body, "policy_change")
	}
	checkDirect(t, change(b, "unauthorized"), 403, "unauthorized", "O06", "scope_denied")
	applied := change(a, "policy-1")
	checkDirect(t, applied, 201, "policy-1", "O06", "")
	if applied.body["Policy_State"] != "applied" || applied.body["Policy_Ref"] != applied.header.Get("Location") {
		t.Fatalf("bad O06 response: %s", applied.raw)
	}
	approve := func(id, fields string) resourceHTTP {
		body := fmt.Sprintf(`{"Request_ID":%q,"Decision":"approve","Decision_Basis_Ref":%q,"Grant_Spec":{"Data_DOI":%q,"DU_DOI":%q,"Scope":{"Actions":["read"],"Fields":%s}}}`,
			id, aliceBasis, doi, b.actor, fields)
		return directPost(t, server, a, "/authorization-decisions", domain.DecideAuthorization, id, body, "decision")
	}
	issued := approve("label", `["label"]`)
	checkDirect(t, issued, 201, "label", "O08", "")
	checkDirect(t, approve("extra", `["label","internal_note"]`), 403, "extra", "O08", "scope_denied")
	block.Store(true)
	result := make(chan resourceHTTP, 1)
	go func() { defer close(result); result <- approve("race", `["label"]`) }()
	select {
	case <-begun:
	case <-time.After(time.Second):
		t.Fatal("OPA evaluation did not start")
	}
	replaced := change(a, "policy-2")
	close(resume)
	checkDirect(t, replaced, 201, "policy-2", "O06", "")
	checkDirect(t, <-result, 503, "race", "O08", "status_unavailable")
	grantRef := issued.body["Grant_Ref"].(string)
	historical := directLookup(t, server, a, grantRef, domain.ReadGrant, "historical-policy")
	checkDirect(t, historical, 200, "historical-policy", "O09", "")
	record := historical.body["Grant_Record"].(map[string]any)
	if record["Policy_Ref"] != applied.body["Policy_Ref"] || record["Policy_Ref"] == replaced.body["Policy_Ref"] ||
		record["Rule_Ref"] != ref {
		t.Fatalf("historical policy changed or was lost: %s", historical.raw)
	}
	holder := directLookup(t, server, b, grantRef, domain.ReadGrant, "holder-view")
	checkDirect(t, holder, 200, "holder-view", "O09", "")
	holderRecord := holder.body["Grant_Record"].(map[string]any)
	if holderRecord["Policy_Ref"] != nil || holderRecord["Rule_Ref"] != nil {
		t.Fatalf("policy references leaked to holder: %s", holder.raw)
	}
	snapshot, err := state.View()
	if err != nil || len(snapshot.Grants) != 1 {
		t.Fatalf("a denied or stale decision was persisted: grants=%d err=%v", len(snapshot.Grants), err)
	}
}
