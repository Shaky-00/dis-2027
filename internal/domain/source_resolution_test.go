package domain

import (
	"encoding/json"
	"testing"
)

func TestSourceConfirmationRequiresPinnedIdentityAndScheme(t *testing.T) {
	key := SourceKey{SourceSystem: "external.example", IDScheme: "catalog", NativeID: "00123"}
	const reference = "https://external.example/authorized-registrar"
	raw, err := json.Marshal([]sourceDeclaration{{SourceKey: key, ConfirmationRef: reference}})
	if err != nil {
		t.Fatal(err)
	}
	descriptor := Descriptor{"Source_Identifiers": raw}
	const doi = "item.data.lab.example"
	policy := &ResourcePolicy{Bindings: map[string]ControlBinding{reference: {Actor: "alice.uid", PublicKey: "pinned", SourceSystem: key.SourceSystem, IDSchemes: []string{key.IDScheme}, DataDOI: doi}}}
	if matches := confirmedSources(descriptor, Identity{ID: "alice.uid", PublicKey: "pinned"}, doi, policy); len(matches) != 1 || matches[0] != key {
		t.Fatalf("authorized confirmation missing: %+v", matches)
	}
	for _, identity := range []Identity{{ID: "bob.uid", PublicKey: "pinned"}, {ID: "alice.uid", PublicKey: "other"}} {
		if matches := confirmedSources(descriptor, identity, doi, policy); len(matches) != 0 {
			t.Fatal("borrowed confirmation ref accepted")
		}
	}
	if matches := confirmedSources(descriptor, Identity{ID: "alice.uid", PublicKey: "pinned"}, "other.data.lab.example", policy); len(matches) != 0 {
		t.Fatal("object-scoped confirmation reused")
	}
}
