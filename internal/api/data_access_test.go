package api_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/han-ry19/DIS-reconstruct/internal/api"
	"github.com/han-ry19/DIS-reconstruct/internal/backend"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"github.com/han-ry19/DIS-reconstruct/internal/resource"
	"github.com/han-ry19/DIS-reconstruct/internal/store"
)

func TestGrantChangesAndDataAccessHTTP(t *testing.T) {
	a := newResourceClient(t, "alice.uid")
	b := newResourceClient(t, "bob.uid")
	c := newResourceClient(t, "carol.uid")
	dir := t.TempDir()
	content, err := resource.OpenLocalFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer content.Close()
	reader := &pausableLocalFiles{LocalFiles: content}
	resources := &domain.ResourcePolicy{DataZone: "data.lab.example", Bindings: map[string]domain.ControlBinding{
		aliceBasis: {Actor: a.actor, PublicKey: a.public, SourceSystem: "registry.example"},
	}}
	policy, err := domain.ParseDirectPolicy([]byte(fmt.Sprintf(`{"reference_base":%q,"signing_basis_ref":%q}`, directBase, signingBasis)), directService)
	if err != nil {
		t.Fatal(err)
	}
	open := func() (*httptest.Server, func()) {
		t.Helper()
		f, err := store.Open(filepath.Join(dir, "state.json"), resourceDomain)
		if err != nil {
			t.Fatal(err)
		}
		s := httptest.NewServer(api.NewBackend(backend.Development{
			Store: f, ResourcePolicy: resources, DirectPolicy: policy, ResourceContent: reader,
		}))
		return s, func() { s.Close(); _ = f.Close() }
	}
	server, closeServer := open()
	defer func() { closeServer() }()
	for _, client := range []resourceClient{a, b, c} {
		client.legacySubmit(t, server, "identity.register", "legacy-user",
			domain.Parameters{IdentityID: client.actor, PublicKey: client.public, Kind: "user"}, 200)
	}
	registered := a.change(t, server, fmt.Sprintf(`{"Request_ID":"register","Resource_Action":"register","Control_Basis_Ref":%q,"Source_System":"registry.example","Descriptor":{"Object_Type":"dataset","Label":"Directory description"}}`, aliceBasis), time.Now().Unix())
	registered.check(t, 201, "register", "")
	doi := registered.body["Data_DOI"].(string)
	path := filepath.Join(dir, doi+".json")
	fixture := []byte(`{"label":"payload","private_note":"restricted"}`)
	writeFixture := func(raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeFixture(fixture)
	grant := directPost(t, server, a, "/authorization-decisions", domain.DecideAuthorization, "direct", fmt.Sprintf(
		`{"Request_ID":"direct","Decision":"approve","Decision_Basis_Ref":%q,"Grant_Spec":{"Data_DOI":%q,"DU_DOI":"bob.uid","Scope":{"Actions":["read"],"Fields":["label","tag"]},"Use_Context":{"Use_Purpose":"review"}}}`,
		aliceBasis, doi), "decision")
	checkDirect(t, grant, 201, "direct", "O08", "")
	grantRef := grant.body["Grant_Ref"].(string)
	change := func(actor resourceClient, id, action, due, scope string) resourceHTTP {
		return directPost(t, server, actor, "/grant-state-changes", domain.ChangeGrant, id, fmt.Sprintf(
			`{"Request_ID":%q,"Grant_Ref":%q,"Change_Action":%q,"Decision_Basis_Ref":%q,"Effective_At":%q%s}`,
			id, grantRef, action, aliceBasis, due, scope), "grant_change")
	}
	now := time.Now().Add(-time.Second).UTC().Format(time.RFC3339)
	labelOnly := `,"Scope":{"Actions":["read"],"Fields":["label"]}`
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	checkDirect(t, change(a, "future", "revoke", future, ""), 400, "future", "O12", "unsupported_constraint")
	checkDirect(t, change(b, "wrong-actor", "revoke", now, ""), 403, "wrong-actor", "O12", "scope_denied")
	checkDirect(t, change(a, "widen", "narrow", now, `,"Scope":{"Actions":["read"]}`), 403, "widen", "O12", "scope_denied")
	narrow := change(a, "narrow", "narrow", now, labelOnly)
	checkDirect(t, narrow, 201, "narrow", "O12", "")
	changeRef := narrow.body["Change_Ref"].(string)
	if narrow.body["Change_State"] != "effective" || narrow.body["Grant_Ref"] != grantRef || narrow.header.Get("Location") != changeRef {
		t.Fatalf("bad change: %s", narrow.raw)
	}
	if retry := change(a, "narrow", "narrow", now, labelOnly); !bytes.Equal(retry.raw, narrow.raw) || retry.status != 201 {
		t.Fatalf("narrow retry changed receipt: %s", retry.raw)
	}
	checkDirect(t, change(a, "narrow", "revoke", now, ""), 409, "narrow", "O12", "request_conflict")
	seen := directLookup(t, server, b, changeRef, domain.ReadGrantChange, "holder")
	checkDirect(t, seen, 200, "holder", "O09", "")
	if seen.body["Effective_At"] != narrow.body["Effective_At"] {
		t.Fatalf("changed effective time: %s", seen.raw)
	}
	checkDirect(t, directLookup(t, server, c, changeRef, domain.ReadGrantChange, "outsider"), 404, "outsider", "O09", "not_available")

	read := func(id, fields string) resourceHTTP {
		return directPost(t, server, b, "/data-access", domain.AccessData, id, fmt.Sprintf(
			`{"Request_ID":%q,"Data_DOI":%q,"Data_Action":"read","Executor_DOI":"bob.uid","Recipient_DOI":"bob.uid","Grant_Ref":%q,"Use_Context":{"Use_Purpose":"review"}%s}`,
			id, doi, grantRef, fields), "data_access")
	}
	checkDirect(t, read("no-tag", `,"Scope":{"Fields":["tag"]}`), 403, "no-tag", "O13", "scope_denied")
	for _, bad := range []string{`["content"]`, `{"label":"one","label":"two"}`} {
		writeFixture([]byte(bad))
		checkDirect(t, read("bad-format", ""), 403, "bad-format", "O13", "delivery_denied")
	}
	writeFixture(fixture)
	readNow := read("read", "")
	if readNow.status != 200 || string(readNow.raw) != `{"label":"payload"}` ||
		readNow.header.Get("DIP-Request-ID") != "read" || readNow.header.Get("DIP-Execution-State") != "succeeded" ||
		readNow.header.Get("DIP-Delivery-State") != "released" || readNow.header.Get("DIP-Execution") == "" || readNow.header.Get("DIP-Receipt") == "" {
		t.Fatalf("incorrect release: %d %v %s", readNow.status, readNow.header, readNow.raw)
	}
	releasedAgain := read("read", "")
	if releasedAgain.status != 200 || releasedAgain.header.Get("DIP-Execution") != readNow.header.Get("DIP-Execution") ||
		releasedAgain.header.Get("DIP-Receipt") == readNow.header.Get("DIP-Receipt") {
		t.Fatalf("retry did not associate the execution and release separately: %v", releasedAgain.header)
	}
	checkDirect(t, read("read", `,"Scope":{"Fields":["label"]}`), 409, "read", "O13", "request_conflict")
	writeFixture([]byte(`{"label":"changed","private_note":"restricted"}`))
	checkDirect(t, read("read", ""), 403, "read", "O13", "delivery_denied")
	writeFixture(fixture)

	paused := &pausedContentRead{loaded: make(chan struct{}), resume: make(chan struct{})}
	reader.pause.Store(paused)
	racingRead := make(chan resourceHTTP, 1)
	go func() {
		defer close(racingRead)
		racingRead <- read("racing", "")
	}()
	defer paused.unblock()
	select {
	case <-paused.loaded:
	case <-time.After(5 * time.Second):
		paused.unblock()
		t.Fatal("the concurrent read did not reach the content adapter")
	}
	revoked := change(a, "revoke", "revoke", now, "")
	paused.unblock()
	checkDirect(t, revoked, 201, "revoke", "O12", "")
	checkDirect(t, <-racingRead, 403, "racing", "O13", "grant_revoked")
	closeServer()
	server, closeServer = open()
	granted := directLookup(t, server, b, grantRef, domain.ReadGrant, "revoked")
	checkDirect(t, granted, 200, "revoked", "O09", "")
	if granted.body["Grant_State"] != "revoked" || granted.body["Effective_At"] != revoked.body["Effective_At"] {
		t.Fatalf("revocation not recovered: %s", granted.raw)
	}
	blocked := read("read", "")
	checkDirect(t, blocked, 403, "read", "O13", "grant_revoked")
	if blocked.header.Get("DIP-Receipt") != "" || blocked.body["label"] != nil || blocked.body["private_note"] != nil {
		t.Fatalf("failed read included delivery data: %s", blocked.raw)
	}
}

type pausableLocalFiles struct {
	*resource.LocalFiles
	pause atomic.Pointer[pausedContentRead]
}

type pausedContentRead struct {
	loaded chan struct{}
	resume chan struct{}
}

func (p *pausedContentRead) unblock() {
	select {
	case <-p.resume:
	default:
		close(p.resume)
	}
}

func (f *pausableLocalFiles) ReadObject(ctx context.Context, doi string) ([]byte, error) {
	raw, err := f.LocalFiles.ReadObject(ctx, doi)
	if pause := f.pause.Swap(nil); pause != nil {
		close(pause.loaded)
		<-pause.resume
	}
	return raw, err
}
