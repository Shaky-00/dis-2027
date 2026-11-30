package dis

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	projection "github.com/han-ry19/DIS-reconstruct/internal/dns"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"github.com/hyperledger/fabric-chaincode-go/shimtest"
)

func TestResourceLedgerPolicyAndPrivateProjection(t *testing.T) {
	const basis = "https://registry.example/control/alice"
	aPub, aKey, _ := ed25519.GenerateKey(nil)
	bPub, bKey, _ := ed25519.GenerateKey(nil)
	init := []byte(fmt.Sprintf(`{"data_zone":"data.lab.example","bindings":{%q:{"actor":"alice.uid","public_key":%q,"source_system":"registry.example","id_schemes":["catalog"]}}}`, basis, base64.StdEncoding.EncodeToString(aPub)))
	stub := shimtest.NewMockStub("dis", &Contract{})
	if resp := stub.MockInit("init", [][]byte{[]byte("Init"), []byte("resource-test"), init}); resp.Status != 200 {
		t.Fatal(resp.Message)
	}
	var tx int
	var resolution domain.ResourceResolution
	var sourceResolution domain.SourceResolution
	invoke := func(r domain.Request, key ed25519.PrivateKey, verb string, want error) domain.Result {
		t.Helper()
		tx++
		r.Domain = "resource-test"
		if r.Timestamp == 0 {
			r.Timestamp = time.Now().Unix()
		}
		if err := domain.Sign(&r, key); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		response := stub.MockInvoke(fmt.Sprintf("tx-%d", tx), [][]byte{[]byte(verb), raw})
		if want != nil {
			if response.Status == 200 || response.Message != want.Error() {
				t.Fatalf("want %v, got status %d: %s", want, response.Status, response.Message)
			}
			return domain.Result{}
		}
		if response.Status != 200 {
			t.Fatal(response.Message)
		}
		var result domain.Result
		if verb == "Submit" && json.Unmarshal(response.Payload, &result) != nil {
			t.Fatal("bad result")
		}
		if verb == "ResolveResource" {
			resolution = domain.ResourceResolution{}
			if err := json.Unmarshal(response.Payload, &resolution); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(response.Payload), "control_basis_ref") || strings.Contains(string(response.Payload), "visibility") {
				t.Fatal("directory resolution contains implementation data")
			}
		}
		if verb == "ResolveSource" {
			sourceResolution = domain.SourceResolution{}
			if err := json.Unmarshal(response.Payload, &sourceResolution); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}
	projected := domain.NewState("resource-test")
	consume := func() domain.Change {
		t.Helper()
		select {
		case event := <-stub.ChaincodeEventsChannel:
			var change domain.Change
			if event.EventName != domain.ZoneUpdateEvent || json.Unmarshal(event.Payload, &change) != nil {
				t.Fatalf("bad event: %s", event.Payload)
			}
			change.Sequence = projected.Sequence + 1
			if err := projection.ApplyChange(&projected, change); err != nil {
				t.Fatal(err)
			}
			return change
		default:
			t.Fatal("missing event")
			return domain.Change{}
		}
	}
	for _, actor := range []struct {
		name string
		pub  ed25519.PublicKey
		key  ed25519.PrivateKey
	}{{"alice.uid", aPub, aKey}, {"bob.uid", bPub, bKey}} {
		invoke(domain.Request{Operation: "identity.register", Actor: actor.name, RequestID: "identity", Parameters: domain.Parameters{IdentityID: actor.name, Kind: "user", PublicKey: base64.StdEncoding.EncodeToString(actor.pub)}}, actor.key, "Submit", nil)
		consume()
	}
	key := domain.SourceKey{SourceSystem: "registry.example", IDScheme: "catalog", NativeID: "00123"}
	claims := json.RawMessage(fmt.Sprintf(`[{"Source_System":"registry.example","ID_Scheme":"catalog","Native_ID":"00123","Confirmation_Ref":%q}]`, basis))
	reg := domain.Request{Operation: domain.ResourceRegister, Actor: "alice.uid", RequestID: "reg-A", Parameters: domain.Parameters{Resource: &domain.ResourceChange{ControlBasisRef: basis, SourceSystem: "registry.example", Descriptor: domain.Descriptor{"Object_Type": json.RawMessage(`"dataset"`), "Label": json.RawMessage(`"Private fixture"`), "Source_Identifiers": claims}}}}
	result := invoke(reg, aKey, "Submit", nil)
	if result.Resource == nil || result.Resource.Revision != "r1" || !strings.HasSuffix(result.ObjectID, ".data.lab.example") {
		t.Fatalf("bad result: %+v", result)
	}
	change := consume()
	if change.Operation != domain.ResourceRegister || change.Data != nil || change.RequestKey != "" || len(projected.Data) != 0 {
		t.Fatalf("resource got into projection: %+v", change)
	}
	reg.Timestamp = time.Now().Unix() + 1
	retry := invoke(reg, aKey, "Submit", nil)
	if retry.ObjectID != result.ObjectID || retry.TransactionID != result.TransactionID || len(stub.ChaincodeEventsChannel) != 0 {
		t.Fatal("retry created a new receipt or event")
	}
	update := domain.Request{Operation: domain.ResourceUpdate, Actor: "bob.uid", RequestID: "update", Parameters: domain.Parameters{DataID: result.ObjectID, Resource: &domain.ResourceChange{ControlBasisRef: basis, ExpectedRevision: "r1", Changes: &domain.ResourceChanges{Descriptor: domain.Descriptor{"Label": json.RawMessage(`"New"`)}}}}}
	invoke(update, bKey, "Submit", domain.ErrScopeDenied)
	update.Actor = "alice.uid"
	if v := invoke(update, aKey, "Submit", nil); v.Resource == nil || v.Resource.Revision != "r2" {
		t.Fatalf("bad update: %+v", v)
	}
	consume()
	update.RequestID = "stale"
	invoke(update, aKey, "Submit", domain.ErrRevisionConflict)
	read := domain.Request{Operation: domain.ResourceResolve, Actor: "alice.uid", RequestID: "lookup", Parameters: domain.Parameters{DataID: result.ObjectID}}
	invoke(read, aKey, "ResolveResource", nil)
	sourceRead := domain.Request{Operation: domain.ResourceResolveSource, Actor: "alice.uid", RequestID: "native", Parameters: domain.Parameters{Source: &key}}
	invoke(sourceRead, aKey, "ResolveSource", nil)
	if sourceResolution.ResourceResolution == nil || sourceResolution.DataDOI != result.ObjectID {
		t.Fatalf("confirmed draft missing from ledger index: %+v", sourceResolution)
	}
	sourceRead.Actor = "bob.uid"
	invoke(sourceRead, bKey, "ResolveSource", domain.ErrNotFound)
	read.Actor = "bob.uid"
	invoke(read, bKey, "ResolveResource", domain.ErrNotFound)
	pub := domain.Request{Operation: domain.ResourcePublish, Actor: "alice.uid", RequestID: "publish", Parameters: domain.Parameters{DataID: result.ObjectID,
		Resource: &domain.ResourceChange{ControlBasisRef: basis, ExpectedRevision: "r2", Visibility: &domain.Visibility{Mode: "restricted", Audience: []string{"bob.uid"}, DescriptorFields: []string{"Label"}, SourceMappings: []domain.SourceDisclosure{{SourceKey: key, Audience: []string{"bob.uid"}}}}}}}
	published := invoke(pub, aKey, "Submit", nil)
	if published.Resource == nil || published.Resource.PublicationState != "published" || published.Resource.PublishedRevision != "r2" {
		t.Fatalf("bad publication: %+v", published)
	}
	publicationEvent := consume()
	if publicationEvent.Data != nil || publicationEvent.RequestKey != "" {
		t.Fatal("publication leaked into DNS event")
	}
	invoke(read, bKey, "ResolveResource", nil)
	if resolution.DataDOI != result.ObjectID || resolution.Revision != "" || resolution.SourceSystem != "" || len(resolution.Descriptor) != 1 || string(resolution.Descriptor["Label"]) != `"New"` {
		t.Fatalf("chaincode returned more than the authorized snapshot: %+v", resolution)
	}
	invoke(sourceRead, bKey, "ResolveSource", nil)
	if sourceResolution.ResourceResolution == nil || sourceResolution.DataDOI != resolution.DataDOI || string(sourceResolution.Descriptor["Label"]) != `"New"` {
		t.Fatalf("source view differs from DOI: %+v", sourceResolution)
	}
	edit := domain.Request{Operation: domain.ResourceUpdate, Actor: "alice.uid", RequestID: "clear-draft-source", Parameters: domain.Parameters{DataID: result.ObjectID, Resource: &domain.ResourceChange{ControlBasisRef: basis, ExpectedRevision: "r3", Changes: &domain.ResourceChanges{Descriptor: domain.Descriptor{"Source_Identifiers": json.RawMessage(`[]`)}}}}}
	invoke(edit, aKey, "Submit", nil)
	consume()
	invoke(sourceRead, bKey, "ResolveSource", nil)
	withdraw := domain.Request{Operation: domain.ResourceWithdraw, Actor: "alice.uid", RequestID: "withdraw", Parameters: domain.Parameters{DataID: result.ObjectID,
		Resource: &domain.ResourceChange{ControlBasisRef: basis, ExpectedRevision: "r4"}}}
	withdrawn := invoke(withdraw, aKey, "Submit", nil)
	if withdrawn.Resource == nil || withdrawn.Resource.PublicationState != "withdrawn" {
		t.Fatalf("bad withdrawal: %+v", withdrawn)
	}
	consume()
	if replay := invoke(pub, aKey, "Submit", nil); replay.TransactionID != published.TransactionID {
		t.Fatal("publish replay changed the receipt")
	}
	invoke(read, bKey, "ResolveResource", domain.ErrNotFound)
	invoke(sourceRead, bKey, "ResolveSource", domain.ErrNotFound)
	if matches, err := sourceObjects(stub, key); err != nil || len(matches) != 0 {
		t.Fatalf("obsolete source index row survived: %d %v", len(matches), err)
	}
	if response := stub.MockInvoke("legacy", [][]byte{[]byte("GetData"), []byte(result.ObjectID)}); response.Status == 200 {
		t.Fatal("legacy Fabric query disclosed the resource")
	}
	if response := stub.MockInvoke("snapshot", [][]byte{[]byte("GetSnapshot")}); response.Status != 200 || strings.Contains(string(response.Payload), result.ObjectID) {
		t.Fatalf("legacy snapshot disclosed the resource: %s", response.Payload)
	}
	if len(stub.ChaincodeEventsChannel) != 0 {
		t.Fatal("failed mutations emitted an event")
	}
}
