package api_test

import (
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/han-ry19/DIS-reconstruct/internal/api"
	"github.com/han-ry19/DIS-reconstruct/internal/backend"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"github.com/han-ry19/DIS-reconstruct/internal/store"
)

func TestResourceFileBackendRecovery(t *testing.T) {
	a := newResourceClient(t, "alice.uid")
	path := filepath.Join(t.TempDir(), "state.json")
	policy := &domain.ResourcePolicy{
		DataZone: "data.lab.example",
		Bindings: map[string]domain.ControlBinding{
			aliceBasis: {Actor: a.actor, PublicKey: a.public, SourceSystem: "registry.example"},
		},
	}
	open := func() (*httptest.Server, func()) {
		t.Helper()
		file, err := store.Open(path, resourceDomain)
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewServer(api.NewBackend(backend.Development{Store: file, ResourcePolicy: policy}))
		close := func() { server.Close(); _ = file.Close() }
		t.Cleanup(close)
		return server, close
	}
	server, close := open()
	a.legacySubmit(t, server, "identity.register", "legacy-identity", domain.Parameters{IdentityID: a.actor, Kind: "user", PublicKey: a.public}, 200)
	raw := `{"Request_ID":"persist-1","Resource_Action":"register","Control_Basis_Ref":"` + aliceBasis + `","Source_System":"registry.example","Descriptor":{"Object_Type":"dataset","Label":"Recover me"}}`
	registered := a.change(t, server, raw, time.Now().Unix())
	registered.check(t, 201, "persist-1", "")
	close()

	server, _ = open()
	resolved := a.get(t, server, registered.header.Get("Location"), "after-restart", time.Now().Unix(), true)
	resolved.check(t, 200, "after-restart", "")
	if resolved.body["Revision"] != "r1" || resolved.body["Descriptor"].(map[string]any)["Label"] != "Recover me" {
		t.Fatalf("registration was not recovered: %s", resolved.raw)
	}
	retry := a.change(t, server, raw, time.Now().Unix()+1)
	retry.check(t, 201, "persist-1", "")
	if string(retry.raw) != string(registered.raw) {
		t.Fatalf("restart changed the original receipt: %s", retry.raw)
	}
}
