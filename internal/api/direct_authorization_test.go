package api_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/han-ry19/DIS-reconstruct/internal/api"
	"github.com/han-ry19/DIS-reconstruct/internal/backend"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"github.com/han-ry19/DIS-reconstruct/internal/store"
)

const directBase = "http://127.0.0.1:8080"
const directService = "dis.lab.example"
const signingBasis = "https://registry.example/mandates/dis"

func TestSubjectAssociationProofAndScope(t *testing.T) {
	issuer := newResourceClient(t, "identity.lab.example")
	policy, err := domain.ParseDirectPolicy([]byte(fmt.Sprintf(
		`{"reference_base":%q,"signing_basis_ref":%q,"issuers":{%q:{"public_key":%q,"sources":{"registry.example":["account"]}}}}`,
		directBase, signingBasis, issuer.actor, issuer.public)), directService)
	if err != nil {
		t.Fatal(err)
	}
	s := &inMemoryResourceStore{state: domain.NewState(resourceDomain)}
	server := httptest.NewServer(api.NewBackend(backend.Development{Store: s, DirectPolicy: policy}))
	defer server.Close()
	subject := newResourceClient(t, "")
	digest := sha256.Sum256([]byte(resourceDomain + "\n" + subject.public))
	subject.actor = fmt.Sprintf("subject-%x.uid", digest[:16])
	claim := domain.SubjectClaim{Domain: resourceDomain, Audience: directService, Issuer: issuer.actor, SubjectDOI: subject.actor,
		PublicKey: subject.public, SourceKey: domain.SourceKey{SourceSystem: "registry.example", IDScheme: "outside", NativeID: "00123"},
		ValidUntil: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	post := func(id string, signer resourceClient) resourceHTTP {
		t.Helper()
		proof, err := domain.SignSubjectProof(claim, signer.key)
		if err != nil {
			t.Fatal(err)
		}
		raw := fmt.Sprintf(`{"Request_ID":%q,"Source_System":"registry.example","ID_Scheme":%q,"Native_ID":"00123","Identity_Proof":{"Proof_Format":"dis-ed25519-source-v1","Proof_Value":%q}}`,
			id, claim.IDScheme, proof)
		return directPost(t, server, subject, "/subject-associations", "dip.subject.associate", id, raw, "subject_association")
	}
	checkDirect(t, post("untrusted-scheme", issuer), 403, "untrusted-scheme", "O02", "scope_denied")
	claim.IDScheme = "account"
	checkDirect(t, post("untrusted-signer", subject), 403, "untrusted-signer", "O02", "scope_denied")
	associated := post("associate", issuer)
	checkDirect(t, associated, 201, "associate", "O02", "")
	ref := associated.header.Get("Location")
	if associated.body["Subject_DOI"] != subject.actor || associated.body["Association_Ref"] != ref ||
		associated.body["Issuer_DOI"] != directService || associated.body["Association_Scope"].(map[string]any)["Native_ID"] != "00123" {
		t.Fatalf("incorrect association: %s", associated.raw)
	}
	checkDirect(t, post("new-id-same-association", issuer), 200, "new-id-same-association", "O02", "")
	recovered := directLookup(t, server, subject, ref, "dip.association.get", "lookup-association")
	checkDirect(t, recovered, 200, "lookup-association", "O02", "")
	if recovered.body["Association_Ref"] != ref {
		t.Fatalf("incorrect record: %s", recovered.raw)
	}
}

func TestDirectAuthorizationFileHTTP(t *testing.T) {
	a := newResourceClient(t, "alice.uid")
	b := newResourceClient(t, "bob.uid")
	c := newResourceClient(t, "carol.uid")
	path := filepath.Join(t.TempDir(), "state.json")
	policy, err := domain.ParseDirectPolicy([]byte(fmt.Sprintf(`{"reference_base":%q,"signing_basis_ref":%q}`, directBase, signingBasis)), directService)
	if err != nil {
		t.Fatal(err)
	}
	resources := &domain.ResourcePolicy{DataZone: "data.lab.example", Bindings: map[string]domain.ControlBinding{
		aliceBasis: {Actor: a.actor, PublicKey: a.public, SourceSystem: "registry.example"},
	}}
	open := func() (*httptest.Server, func()) {
		t.Helper()
		f, err := store.Open(path, resourceDomain)
		if err != nil {
			t.Fatal(err)
		}
		s := httptest.NewServer(api.NewBackend(backend.Development{Store: f, ResourcePolicy: resources, DirectPolicy: policy}))
		close := func() { s.Close(); _ = f.Close() }
		t.Cleanup(close)
		return s, close
	}
	server, close := open()
	for _, client := range []resourceClient{a, b, c} {
		client.legacySubmit(t, server, "identity.register", "legacy-user", domain.Parameters{IdentityID: client.actor, PublicKey: client.public, Kind: "user"}, 200)
	}
	registered := a.change(t, server, `{"Request_ID":"reg","Resource_Action":"register","Control_Basis_Ref":"`+aliceBasis+`","Source_System":"registry.example","Descriptor":{"Object_Type":"dataset","Label":"DIP demo"}}`, time.Now().Unix())
	registered.check(t, 201, "reg", "")
	doi := registered.body["Data_DOI"].(string)
	a.change(t, server, fmt.Sprintf(`{"Request_ID":"publish","Resource_Action":"publish","Control_Basis_Ref":%q,"Data_DOI":%q,"Expected_Revision":"r1","Visibility":{"Mode":"restricted","Audience":["bob.uid"],"Descriptor_Fields":["Label"]}}`, aliceBasis, doi), time.Now().Unix()).check(t, 200, "publish", "")

	expiry := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	spec := fmt.Sprintf(`"Data_DOI":%q,"DU_DOI":"bob.uid","Executor_DOI":"bob.uid","Recipient_DOI":"bob.uid","Scope":{"Actions":["read"],"Fields":["label"]},"Use_Context":{"Use_Purpose":"review","Task_ID":"t"},"Valid_Until":%q`, doi, expiry)
	apply := func(id string, contents string) resourceHTTP {
		return directPost(t, server, b, "/authorization-requests", "dip.application.request", id, fmt.Sprintf(`{"Request_ID":%q,%s}`, id, contents), "application")
	}
	application := apply("apply", spec)
	checkDirect(t, application, 202, "apply", "O07", "")
	appRef := application.header.Get("Location")
	if appRef != application.body["Application_Ref"] || application.body["Application_State"] != "pending" {
		t.Fatalf("incorrect pending receipt: %s", application.raw)
	}
	retry := apply("apply", spec)
	if !bytes.Equal(retry.raw, application.raw) || retry.header.Get("Location") != appRef {
		t.Fatalf("retry changed application receipt: %s", retry.raw)
	}
	checkDirect(t, apply("apply", strings.Replace(spec, "review", "train", 1)), 409, "apply", "O07", "request_conflict")

	decide := func(decider resourceClient, id, decision, ref, grantSpec string) resourceHTTP {
		raw := fmt.Sprintf(`{"Request_ID":%q,"Decision":%q,"Decision_Basis_Ref":%q`, id, decision, aliceBasis)
		if ref != "" {
			raw += fmt.Sprintf(`,"Application_Ref":%q`, ref)
		}
		if grantSpec != "" {
			raw += `,"Grant_Spec":{` + grantSpec + "}"
		}
		return directPost(t, server, decider, "/authorization-decisions", "dip.authorization.decide", id, raw+"}", "decision")
	}
	checkDirect(t, decide(b, "attempt", "approve", appRef, spec), 403, "attempt", "O08", "scope_denied")
	badRef := fmt.Sprintf(`{"Request_ID":"empty-ref","Decision":"approve","Decision_Basis_Ref":%q,"Application_Ref":"","Grant_Spec":{%s}}`, aliceBasis, spec)
	checkDirect(t, directPost(t, server, a, "/authorization-decisions", "dip.authorization.decide", "empty-ref", badRef, "decision"),
		400, "empty-ref", "O08", "invalid_request")
	checkDirect(t, decide(a, "broader", "approve", appRef, strings.Replace(spec, `,"Fields":["label"]`, "", 1)), 403, "broader", "O08", "scope_denied")
	checkDirect(t, decide(a, "longer", "approve", appRef, strings.Replace(spec, expiry, time.Now().Add(2*time.Hour).UTC().Format(time.RFC3339), 1)), 403, "longer", "O08", "scope_denied")
	approved := decide(a, "approve", "approve", appRef, spec)
	checkDirect(t, approved, 201, "approve", "O08", "")
	grantRef := approved.header.Get("Location")
	if grantRef == appRef || approved.body["Grant_Ref"] != grantRef || approved.body["Application_Ref"] != appRef || approved.body["Grant_State"] != "active" {
		t.Fatalf("incorrect approval receipt: %s", approved.raw)
	}
	checkDirect(t, decide(a, "already-decided", "reject", appRef, ""), 409, "already-decided", "O08", "request_conflict")
	checkDirect(t, directLookup(t, server, c, grantRef, "dip.grant.get", "outside"), 404, "outside", "O09", "not_available")

	another := apply("another", spec)
	checkDirect(t, another, 202, "another", "O07", "")
	if another.header.Get("Location") == appRef {
		t.Fatal("the second application reused the first record")
	}
	refused := decide(a, "deny", "reject", another.header.Get("Location"), "")
	checkDirect(t, refused, 200, "deny", "O08", "")
	if refused.body["Application_State"] != "rejected" || refused.body["Grant_Ref"] != nil {
		t.Fatalf("incorrect rejection: %s", refused.raw)
	}
	direct := decide(a, "direct", "approve", "", spec)
	checkDirect(t, direct, 201, "direct", "O08", "")
	if direct.body["Application_Ref"] != nil || direct.body["Grant_Ref"] == grantRef {
		t.Fatalf("incorrect direct grant: %s", direct.raw)
	}
	close()

	server, _ = open()
	retried := decide(a, "approve", "approve", appRef, spec)
	if !bytes.Equal(retried.raw, approved.raw) || retried.header.Get("Location") != grantRef {
		t.Fatalf("restart changed approved receipt: %s", retried.raw)
	}
	app := directLookup(t, server, b, appRef, "dip.application.get", "find-app")
	checkDirect(t, app, 200, "find-app", "O09", "")
	if app.body["Application_State"] != "approved" || app.body["Grant_Ref"] != grantRef {
		t.Fatalf("application lost its linked grant after restart: %s", app.raw)
	}
	grant := directLookup(t, server, b, grantRef, "dip.grant.get", "find-grant")
	checkDirect(t, grant, 200, "find-grant", "O09", "")
	record := grant.body["Grant_Record"].(map[string]any)
	if grant.body["Grant_State"] != "active" || grant.body["Status_Source"] != grantRef || grant.body["As_Of"] == nil ||
		grant.body["Effective_At"] == nil || record["Decider_DOI"] != a.actor || record["Issuer_DOI"] != directService ||
		record["Decision_Basis_Ref"] != aliceBasis || record["Signing_Basis_Ref"] != signingBasis {
		t.Fatalf("incorrect authoritative grant: %s", grant.raw)
	}
	for op, want := range map[string][]string{
		"O07": {"/authorization-requests"}, "O08": {"/authorization-decisions"},
		"O09": {"/authorization-requests/{id}", "/grants/{id}", "/grant-state-changes/{id}"},
		"O12": {"/grant-state-changes"}, "O13": nil,
	} {
		caps := b.get(t, server, "/capabilities?Operation_ID="+op, "cap-"+op, time.Now().Unix(), false)
		checkDirect(t, caps, 200, "cap-"+op, "O01", "")
		endpoints := caps.body["Endpoints"].(map[string]any)
		if len(want) == 0 {
			if len(endpoints) != 0 {
				t.Fatalf("unavailable capability was announced: %s", caps.raw)
			}
		} else {
			entries, _ := endpoints[op].([]any)
			if len(entries) != len(want) {
				t.Fatalf("incorrect advertised URI: %s", caps.raw)
			}
			for i, path := range want {
				if entries[i].(map[string]any)["Endpoint_URI"] != directBase+path {
					t.Fatalf("incorrect advertised URI: %s", caps.raw)
				}
			}
		}
	}
}

func directPost(t *testing.T, server *httptest.Server, c resourceClient, path, op, id, raw, parameter string) resourceHTTP {
	t.Helper()
	// Build the HTTP body first. Go's encoder is used only to create the required signature.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "Request_ID")
	input, err := json.Marshal(map[string]any{parameter: fields})
	if err != nil {
		t.Fatal(err)
	}
	var params domain.Parameters
	if err := json.Unmarshal(input, &params); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("POST", server.URL+path, strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	setResourceHeaders(req, c.signed(t, op, id, params, time.Now().Unix()))
	return c.send(t, req)
}

func directLookup(t *testing.T, server *httptest.Server, c resourceClient, ref, op, requestID string) resourceHTTP {
	t.Helper()
	u, err := url.Parse(ref)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("GET", server.URL+u.Path, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := u.Path[strings.LastIndex(u.Path, "/")+1:]
	req.Header.Set("DIP-Request-ID", requestID)
	setResourceHeaders(req, c.signed(t, op, requestID, domain.Parameters{RecordID: id}, time.Now().Unix()))
	return c.send(t, req)
}

func checkDirect(t *testing.T, r resourceHTTP, status int, requestID, operation, code string) {
	t.Helper()
	media := "application/json"
	if code != "" {
		media = "application/problem+json"
		if r.body["Operation_ID"] != operation || r.body["Error_Code"] != code || r.body["status"] != float64(status) {
			t.Fatalf("incorrect error response: %s", r.raw)
		}
	}
	if r.status != status || r.header.Get("Content-Type") != media || r.header.Get("DIP-Request-ID") != requestID || r.body["Request_ID"] != requestID {
		t.Fatalf("status=%d expected=%d headers=%v body=%s", r.status, status, r.header, r.raw)
	}
}
