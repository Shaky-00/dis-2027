package api_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/han-ry19/DIS-reconstruct/internal/api"
	"github.com/han-ry19/DIS-reconstruct/internal/backend"
	"github.com/han-ry19/DIS-reconstruct/internal/dns"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

const resourceDomain = "resource-tests"
const aliceBasis = "https://registry.example/control/alice"
const bobBasis = "https://registry.example/control/bob"

func TestResourceRegistrationResolutionAndRevisionHTTP(t *testing.T) {
	a := newResourceClient(t, "alice.uid")
	b := newResourceClient(t, "bob.uid")
	legacyApp := newResourceClient(t, "app.uid")
	store := &inMemoryResourceStore{state: domain.NewState(resourceDomain)}
	policy, err := domain.ParseResourcePolicy([]byte(fmt.Sprintf(`{"data_zone":"data.lab.example","bindings":{
		%q:{"actor":"alice.uid","public_key":%q,"source_system":"registry.example"},
		%q:{"actor":"bob.uid","public_key":%q,"source_system":"registry.example","data_doi":"reserved.data.lab.example"}}}`,
		aliceBasis, a.public, bobBasis, b.public)))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(api.NewBackend(backend.Development{Store: store, ResourcePolicy: policy}))
	t.Cleanup(server.Close)
	for _, client := range []resourceClient{a, b, legacyApp} {
		kind := "user"
		if client.actor == legacyApp.actor {
			kind = "application"
		}
		client.legacySubmit(t, server, "identity.register", "identity", domain.Parameters{IdentityID: client.actor, Kind: kind, PublicKey: client.public}, 200)
	}

	now := time.Now().Unix()
	register := `{"Request_ID":"reg-A","Resource_Action":"register","Control_Basis_Ref":"` + aliceBasis + `","Source_System":"registry.example","Descriptor":{"Object_Type":"dataset","Label":"Private fixture","Controller_DOI":"alice.uid","Field_Descriptions":{"z":"Last","a":"First"},"DLR":[{"Endpoint_URI":"https://data.example/controlled","Endpoint_Purpose":"access"}]}}`
	registered := a.change(t, server, register, now)
	registered.check(t, 201, "reg-A", "")
	doi, _ := registered.body["Data_DOI"].(string)
	if !strings.HasSuffix(doi, ".data.lab.example") || registered.body["Revision"] != "r1" || registered.body["Registration_State"] != "registered" || registered.body["Publication_State"] != "unpublished" || registered.header.Get("Location") != "/objects/"+doi {
		t.Fatalf("bad registration: %s", registered.raw)
	}
	t.Logf("A POST /resource-changes (register) → %d %s ID=%s %s", registered.status, registered.header.Get("Content-Type"), registered.header.Get("DIP-Request-ID"), registered.raw)

	reordered := strings.Replace(register, `{"z":"Last","a":"First"}`, `{"a":"First","z":"Last"}`, 1)
	retried := a.change(t, server, reordered, now+1)
	retried.check(t, 201, "reg-A", "")
	if string(retried.raw) != string(registered.raw) || retried.header.Get("Location") != registered.header.Get("Location") {
		t.Fatal("business retry changed the registration response")
	}
	a.change(t, server, strings.Replace(register, "Private fixture", "Changed", 1), now).check(t, 409, "reg-A", "request_conflict")

	// B can resolve independently if allowed, since lookup only needs the known DOI.
	resolved := a.get(t, server, "/objects/"+strings.ToUpper(doi)+".", "resolve-A", now, true)
	resolved.check(t, 200, "resolve-A", "")
	if resolved.body["Data_DOI"] != doi || resolved.body["Revision"] != "r1" || resolved.body["Source_System"] != "registry.example" ||
		resolved.body["Descriptor"].(map[string]any)["Label"] != "Private fixture" || resolved.body["Content"] != nil {
		t.Fatalf("bad resolution: %s", resolved.raw)
	}
	t.Logf("A GET /objects/{doi} → %d %s ID=%s %s", resolved.status, resolved.header.Get("Content-Type"), resolved.header.Get("DIP-Request-ID"), resolved.raw)
	blocked := b.get(t, server, "/objects/"+doi, "resolve-B", now, true)
	blocked.check(t, 404, "resolve-B", "not_available")
	unknown := b.get(t, server, "/objects/missing.data.lab.example", "resolve-B", now, true)
	unknown.check(t, 404, "resolve-B", "not_available")
	if !bytes.Equal(blocked.raw, unknown.raw) {
		t.Fatal("hidden record distinguished from missing record")
	}
	t.Logf("B GET /objects/{doi} → %d %s ID=%s %s", blocked.status, blocked.header.Get("Content-Type"), blocked.header.Get("DIP-Request-ID"), blocked.raw)
	b.get(t, server, "/objects/"+doi, "anonymous", now, false).check(t, 404, "anonymous", "not_available")
	forged := b.signed(t, domain.ResourceResolve, "forged", domain.Parameters{DataID: doi}, now)
	forged.Actor = a.actor
	req, _ := http.NewRequest("GET", server.URL+"/objects/"+doi, nil)
	req.Header.Set("DIP-Request-ID", "forged")
	setResourceHeaders(req, forged)
	forgedResponse := b.send(t, req)
	forgedResponse.check(t, 401, "forged", "authentication_required")
	if forgedResponse.header.Get("WWW-Authenticate") == "" {
		t.Fatal("missing authentication challenge")
	}

	update := func(id, basis, label, rev string) string {
		return fmt.Sprintf(`{"Request_ID":%q,"Resource_Action":"update","Data_DOI":%q,"Control_Basis_Ref":%q,"Expected_Revision":%q,"Changes":{"Descriptor":{"Label":%q}}}`, id, doi, basis, rev, label)
	}
	b.change(t, server, update("steal-ref", aliceBasis, "Unauthorized", "r1"), now).check(t, 403, "steal-ref", "scope_denied")
	b.change(t, server, update("own-ref", bobBasis, "Unauthorized", "r1"), now).check(t, 403, "own-ref", "scope_denied")
	a.change(t, server, update("reg-A", aliceBasis, "Cross variant", "r1"), now).check(t, 409, "reg-A", "request_conflict")
	a.change(t, server, `{"Request_ID":"visibility","Resource_Action":"update","Data_DOI":`+strconv.Quote(doi)+`,"Control_Basis_Ref":`+strconv.Quote(aliceBasis)+`,"Expected_Revision":"r1","Changes":{"Visibility":{"Mode":"restricted","Audience":["bob.uid"]}}}`, now).check(t, 200, "visibility", "")
	b.get(t, server, "/objects/"+doi, "resolve-B-restricted", now, true).check(t, 404, "resolve-B-restricted", "not_available")

	// Two independent HTTP requests compete on r2; exactly one advances it.
	requests := []string{update("race-left", aliceBasis, "Left", "r2"), update("race-right", aliceBasis, "Right", "r2")}
	prepared := []*http.Request{a.changeRequest(t, server, requests[0], now), a.changeRequest(t, server, requests[1], now)}
	type outcome struct {
		response resourceHTTP
		err      error
		index    int
	}
	out := make(chan outcome, 2)
	for i, r := range prepared {
		go func(i int, r *http.Request) {
			result, err := readResourceHTTP(a.client, r)
			out <- outcome{result, err, i}
		}(i, r)
	}
	winner := -1
	for range prepared {
		result := <-out
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.response.status == 200 {
			if winner >= 0 || result.response.body["Revision"] != "r3" {
				t.Fatalf("multiple winners or bad revision: %s", result.response.raw)
			}
			winner = result.index
		} else {
			result.response.check(t, 409, []string{"race-left", "race-right"}[result.index], "revision_conflict")
		}
	}
	if winner < 0 {
		t.Fatal("no winner")
	}
	winAgain := a.change(t, server, requests[winner], now+2)
	if winAgain.status != 200 || winAgain.body["Revision"] != "r3" {
		t.Fatalf("update retry changed its result: %s", winAgain.raw)
	}
	a.change(t, server, update("next-stale", aliceBasis, "Stale", "r2"), now).check(t, 409, "next-stale", "revision_conflict")
	a.get(t, server, "/objects/"+doi, "final-A", now, true).check(t, 200, "final-A", "")
	if a.get(t, server, "/objects/"+doi, "check-r3", now, true).body["Revision"] != "r3" {
		t.Fatal("retry advanced revision")
	}

	reserved := b.change(t, server, fmt.Sprintf(`{"Request_ID":"reg-reserved","Resource_Action":"register","Data_DOI":"RESERVED.DATA.LAB.EXAMPLE.","Control_Basis_Ref":%q,"Source_System":"registry.example","Descriptor":{"Object_Type":"dataset"}}`, bobBasis), now)
	reserved.check(t, 201, "reg-reserved", "")
	if reserved.body["Data_DOI"] != "reserved.data.lab.example" {
		t.Fatalf("configured DOI not honored: %s", reserved.raw)
	}
	b.change(t, server, strings.Replace(register, aliceBasis, bobBasis, 1), now).check(t, 403, "reg-A", "scope_denied")
	legacy := "e50021a0-bd86-4273-9cfe-c0ffeed3dcaf.data"
	a.legacySubmit(t, server, "data.register", "legacy-data", domain.Parameters{DataID: legacy, Address: "https://legacy.example/object", DataSignature: base64.StdEncoding.EncodeToString(make([]byte, 64)), Profile: &domain.DataProfile{Label: "Legacy"}}, 200)
	legacyApp.legacySubmit(t, server, "authorization.request", "legacy-request", domain.Parameters{DataID: legacy, Recipient: legacyApp.actor, Permissions: []string{"Read"}, ExpiresAt: now + 600}, 200)
	a.legacySubmit(t, server, "authorization.decide", "legacy-approve", domain.Parameters{DataID: legacy, Recipient: legacyApp.actor, Status: domain.AuthorizationApproved}, 200)
	legacyApp.legacySubmit(t, server, "authorization.request", "private-attempt", domain.Parameters{DataID: doi, Recipient: legacyApp.actor, Permissions: []string{"Read"}, ExpiresAt: now + 600}, 404)
	a.legacySubmit(t, server, "data.update", "private-legacy-attempt", domain.Parameters{DataID: doi, Field: "RP", NewContent: b.actor}, 404)
	a.legacySubmit(t, server, domain.ResourceUpdate, "legacy-envelope", domain.Parameters{DataID: doi, Resource: &domain.ResourceChange{ControlBasisRef: aliceBasis}}, 400)
	if got := b.get(t, server, "/legacy/data/"+legacy, "legacy", now, false); got.status != 200 || got.body["address"] != "https://legacy.example/object" || got.body["resource"] != nil {
		t.Fatalf("legacy data regression: %s", got.raw)
	}
	if got := b.get(t, server, "/legacy/data/"+doi, "private-legacy", now, false); got.status != 404 || got.body["code"] != "not_found" {
		t.Fatalf("legacy route disclosed protected data: %s", got.raw)
	}
	if got := a.get(t, server, "/legacy/authorizations?data_id="+legacy+"&recipient="+legacyApp.actor, "legacy-grant", now, false); got.status != 200 || got.body["status"] != "approved" {
		t.Fatalf("legacy authorization regression: %s", got.raw)
	}
	snapshot, err := store.View()
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Data) != 3 {
		t.Fatalf("expected two O03 records and one legacy record, have %d", len(snapshot.Data))
	}
	zones, err := dns.Project(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var legacyRecords int
	for _, records := range zones {
		for _, rr := range records {
			if strings.Contains(rr.String(), doi) || strings.Contains(rr.String(), reserved.body["Data_DOI"].(string)) || strings.Contains(rr.String(), "data.example/controlled") {
				t.Fatalf("DNS disclosed protected record: %s", rr)
			}
			if strings.Contains(rr.Header().Name, legacy) {
				legacyRecords++
			}
		}
	}
	if legacyRecords != 4 {
		t.Fatalf("missing legacy data/authorization DNS records: %d", legacyRecords)
	}
}

func TestResourceDIPValidationHTTP(t *testing.T) {
	a := newResourceClient(t, "alice.uid")
	store := &inMemoryResourceStore{state: domain.NewState(resourceDomain)}
	server := httptest.NewServer(api.NewBackend(backend.Development{Store: store, ResourcePolicy: &domain.ResourcePolicy{DataZone: "data.lab.example", Bindings: map[string]domain.ControlBinding{aliceBasis: {Actor: a.actor, PublicKey: a.public, SourceSystem: "registry.example"}}}}))
	t.Cleanup(server.Close)
	a.legacySubmit(t, server, "identity.register", "identity", domain.Parameters{IdentityID: a.actor, Kind: "user", PublicKey: a.public}, 200)
	now := time.Now().Unix()
	for _, test := range []struct {
		raw, id, code string
		status        int
	}{
		{`{"Request_ID":"unknown","Resource_Action":"register","source_system":"registry.example"}`, "unknown", "invalid_request", 400},
		{`{"Request_ID":"partial-json","Resource_Action":`, "partial-json", "invalid_request", 400},
		{`{"Request_ID":"publish","Resource_Action":"publish"}`, "publish", "authentication_required", 401},
		{`{"Request_ID":"withdraw","Resource_Action":"withdraw"}`, "withdraw", "authentication_required", 401},
		{`{"Request_ID":"custody","Resource_Action":"register","Custody_Receipt_Ref":"https://host.example/receipts/a"}`, "custody", "unsupported_constraint", 400},
		{`{"Request_ID":"unsigned","Resource_Action":"register"}`, "unsigned", "authentication_required", 401},
		{`{"Request_ID":"ambiguous","Request_ID":"also-ambiguous","Resource_Action":"register"}`, "", "invalid_request", 400},
		{`{"Resource_Action":"register"}`, "", "invalid_request", 400},
	} {
		r, err := http.NewRequest("POST", server.URL+"/resource-changes", strings.NewReader(test.raw))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		a.send(t, r).check(t, test.status, test.id, test.code)
	}
	base := `{"Request_ID":"valid-id","Resource_Action":"register","Control_Basis_Ref":"` + aliceBasis + `","Source_System":"registry.example","Descriptor":{"Label":"missing type"}}`
	a.change(t, server, base, now).check(t, 400, "valid-id", "invalid_request")
	base = strings.Replace(base, `"Label":"missing type"`, `"Object_Type":"dataset","Controller_DOI":"bob.uid"`, 1)
	a.change(t, server, base, now).check(t, 403, "valid-id", "scope_denied")
	base = strings.Replace(base, `,"Controller_DOI":"bob.uid"`, ``, 1)
	a.change(t, server, base, now-301).check(t, 401, "valid-id", "authentication_required")
	joint := strings.Replace(base, `"Object_Type":"dataset"`, `"Object_Type":"dataset","Authorizations":[{"Right_Type":"joint_control"}]`, 1)
	a.change(t, server, joint, now).check(t, 400, "valid-id", "unsupported_constraint")
	wrongMediaType := a.changeRequest(t, server, base, now)
	wrongMediaType.Header.Set("Content-Type", "text/plain")
	a.send(t, wrongMediaType).check(t, 400, "valid-id", "invalid_request")
	a.get(t, server, "/objects/no-dots", "invalid-doi", now, false).check(t, 400, "invalid-doi", "invalid_request")
	a.get(t, server, "/objects/unknown.data.lab.example", "", now, false).check(t, 400, "", "invalid_request")
	capability := a.get(t, server, "/capabilities?Operation_ID=O03", "discovery", now, false)
	capability.check(t, 200, "discovery", "")
	if entries := capability.body["Operations"].([]any); len(entries) != 1 || entries[0] != "O03" {
		t.Fatalf("configured registry did not advertise O03: %s", capability.raw)
	}
	capability = a.get(t, server, "/capabilities?Operation_ID=O04", "discovery2", now, false)
	capability.check(t, 200, "discovery2", "")
	if entries := capability.body["Operations"].([]any); len(entries) != 0 {
		t.Fatalf("advertised partial O04: %s", capability.raw)
	}

	// A client that only implements the documented byte format can sign without domain.Sign.
	r, err := http.NewRequest("POST", server.URL+"/resource-changes", strings.NewReader(base))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	envelope := fmt.Sprintf(`{"domain":"resource-tests","operation":"resource.register","actor":"alice.uid","request_id":"valid-id","timestamp":%d,"parameters":{"resource":{"Control_Basis_Ref":"https://registry.example/control/alice","Source_System":"registry.example","Descriptor":{"Object_Type":"dataset"}}},"signature":""}`, now)
	setResourceHeaders(r, domain.Request{Domain: resourceDomain, Actor: a.actor, Timestamp: now, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(a.key, []byte("DIS-request-v1\n"+envelope)))})
	a.send(t, r).check(t, 201, "valid-id", "")
}

type inMemoryResourceStore struct {
	mu    sync.Mutex
	state domain.State
}

func (s *inMemoryResourceStore) View() (domain.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneTestState(s.state)
}

func (s *inMemoryResourceStore) Update(fn func(*domain.State) (domain.Result, error)) (domain.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, err := cloneTestState(s.state)
	if err != nil {
		return domain.Result{}, err
	}
	result, err := fn(&next)
	if err == nil {
		s.state = next
	}
	return result, err
}

func cloneTestState(s domain.State) (domain.State, error) {
	var cloned domain.State
	b, err := json.Marshal(s)
	if err != nil {
		return cloned, err
	}
	err = json.Unmarshal(b, &cloned)
	return cloned, err
}

type resourceClient struct {
	actor, public string
	key           ed25519.PrivateKey
	client        *http.Client
}

func newResourceClient(t *testing.T, actor string) resourceClient {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	return resourceClient{actor, base64.StdEncoding.EncodeToString(pub), key, &http.Client{Transport: transport, Timeout: 5 * time.Second}}
}

func (c resourceClient) signed(t *testing.T, operation, id string, p domain.Parameters, timestamp int64) domain.Request {
	t.Helper()
	r := domain.Request{Domain: resourceDomain, Actor: c.actor, Operation: operation, RequestID: id, Parameters: p, Timestamp: timestamp}
	if err := domain.Sign(&r, c.key); err != nil {
		t.Fatal(err)
	}
	return r
}

func (c resourceClient) legacySubmit(t *testing.T, server *httptest.Server, operation, id string, p domain.Parameters, want int) {
	t.Helper()
	b, err := json.Marshal(c.signed(t, operation, id, p, time.Now().Unix()))
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.NewRequest("POST", server.URL+"/legacy/transactions", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	got := c.send(t, r)
	if got.status != want {
		t.Fatalf("%s got %d: %s", operation, got.status, got.raw)
	}
}

func (c resourceClient) changeRequest(t *testing.T, server *httptest.Server, body string, now int64) *http.Request {
	t.Helper()
	var input struct {
		RequestID string `json:"Request_ID"`
		Action    string `json:"Resource_Action"`
		DOI       string `json:"Data_DOI"`
		domain.ResourceChange
	}
	if err := json.Unmarshal([]byte(body), &input); err != nil {
		t.Fatal(err)
	}
	signed := c.signed(t, "resource."+input.Action, input.RequestID, domain.Parameters{DataID: strings.ToLower(strings.TrimSuffix(input.DOI, ".")), Resource: &input.ResourceChange}, now)
	r, err := http.NewRequest("POST", server.URL+"/resource-changes", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	setResourceHeaders(r, signed)
	return r
}

func (c resourceClient) change(t *testing.T, server *httptest.Server, body string, now int64) resourceHTTP {
	t.Helper()
	return c.send(t, c.changeRequest(t, server, body, now))
}

func (c resourceClient) get(t *testing.T, server *httptest.Server, path, id string, now int64, signed bool) resourceHTTP {
	t.Helper()
	r, err := http.NewRequest("GET", server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if id != "" {
		r.Header.Set("DIP-Request-ID", id)
	}
	if signed {
		doi := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(path, "/objects/"), "."))
		setResourceHeaders(r, c.signed(t, domain.ResourceResolve, id, domain.Parameters{DataID: doi}, now))
	}
	return c.send(t, r)
}

func setResourceHeaders(r *http.Request, request domain.Request) {
	r.Header.Set("DIS-Domain", request.Domain)
	r.Header.Set("DIS-Actor", request.Actor)
	r.Header.Set("DIS-Timestamp", strconv.FormatInt(request.Timestamp, 10))
	r.Header.Set("DIS-Signature", request.Signature)
}

type resourceHTTP struct {
	status int
	header http.Header
	raw    []byte
	body   map[string]any
}

func readResourceHTTP(client *http.Client, r *http.Request) (resourceHTTP, error) {
	resp, err := client.Do(r)
	if err != nil {
		return resourceHTTP{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resourceHTTP{}, err
	}
	result := resourceHTTP{status: resp.StatusCode, header: resp.Header, raw: body}
	err = json.Unmarshal(body, &result.body)
	return result, err
}

func (c resourceClient) send(t *testing.T, r *http.Request) resourceHTTP {
	t.Helper()
	response, err := readResourceHTTP(c.client, r)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func (r resourceHTTP) check(t *testing.T, status int, id, code string) {
	t.Helper()
	contentType := "application/json"
	if code != "" {
		contentType = "application/problem+json"
	}
	gotID := r.header.Get("DIP-Request-ID")
	if r.status != status || r.header.Get("Content-Type") != contentType || gotID == "" || r.body["Request_ID"] != gotID || (id != "" && gotID != id) || (id == "" && !strings.HasPrefix(gotID, "diagnostic-")) {
		t.Fatalf("status=%d headers=%v body=%s", r.status, r.header, r.raw)
	}
	if code != "" && (r.body["Error_Code"] != code || r.body["status"] != float64(status) || (r.body["Operation_ID"] != "O03" && r.body["Operation_ID"] != "O04")) {
		t.Fatalf("wrong DIP error: %s", r.raw)
	}
}
