package domain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"
)

const SubjectProofFormat = "dis-ed25519-source-v1"

type SubjectAssociationInput struct {
	SourceKey
	SubjectDOI string        `json:"Subject_DOI,omitempty"`
	Proof      IdentityProof `json:"Identity_Proof"`
}

type IdentityProof struct {
	Format string `json:"Proof_Format,omitempty"`
	Value  string `json:"Proof_Value,omitempty"`
	Ref    string `json:"Proof_Ref,omitempty"`
}

// SubjectClaim is the payload authenticated by the external source issuer.
type SubjectClaim struct {
	Domain     string `json:"Domain"`
	Audience   string `json:"Audience"`
	Issuer     string `json:"Source_Issuer_DOI"`
	SubjectDOI string `json:"Subject_DOI"`
	PublicKey  string `json:"Subject_Public_Key"`
	SourceKey
	ValidUntil string `json:"Valid_Until"`
}

type SubjectProof struct {
	Claim     SubjectClaim `json:"Claim"`
	Signature string       `json:"Signature"`
}

type AssociationScope struct {
	SourceSystem string `json:"Source_System"`
	IDScheme     string `json:"ID_Scheme"`
	NativeID     string `json:"Native_ID"`
	SourceIssuer string `json:"Source_Issuer_DOI"`
}

type SubjectAssociation struct {
	SubjectDOI string           `json:"Subject_DOI"`
	Ref        string           `json:"Association_Ref"`
	IssuerDOI  string           `json:"Issuer_DOI"`
	Scope      AssociationScope `json:"Association_Scope"`
}

func subjectProofBytes(claim SubjectClaim) []byte {
	raw, _ := json.Marshal(claim) // The claim has only string members.
	return append([]byte("DIS-source-proof-v1\n"), raw...)
}

func SignSubjectProof(claim SubjectClaim, key ed25519.PrivateKey) (string, error) {
	if len(key) != ed25519.PrivateKeySize {
		return "", ErrInvalid
	}
	proof := SubjectProof{Claim: claim, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, subjectProofBytes(claim)))}
	raw, err := json.Marshal(proof)
	return base64.RawURLEncoding.EncodeToString(raw), err
}

func subjectProof(r Request) (SubjectProof, ed25519.PublicKey, error) {
	input := r.Parameters.SubjectAssociation
	if input == nil || !input.SourceKey.valid() || (input.Proof.Value == "") == (input.Proof.Ref == "") {
		return SubjectProof{}, nil, ErrInvalid
	}
	if input.Proof.Ref != "" {
		return SubjectProof{}, nil, ErrUnsupportedConstraint
	}
	if input.Proof.Format == "" {
		return SubjectProof{}, nil, ErrInvalid
	}
	if input.Proof.Format != SubjectProofFormat {
		return SubjectProof{}, nil, ErrUnsupportedConstraint
	}
	raw, err := base64.RawURLEncoding.DecodeString(input.Proof.Value)
	var proof SubjectProof
	if err != nil || decodeDirectJSON(raw, &proof) != nil {
		return SubjectProof{}, nil, ErrInvalid
	}
	key, err := decodeKey(proof.Claim.PublicKey)
	return proof, key, err
}

func associateSubject(s *State, r Request, proof SubjectProof, now time.Time, policy *DirectPolicy) (SubjectAssociation, bool, error) {
	input := r.Parameters.SubjectAssociation
	claim := proof.Claim
	trust, ok := policy.Issuers[claim.Issuer]
	key, keyErr := decodeKey(trust.PublicKey)
	expiry, timeErr := time.Parse(time.RFC3339, claim.ValidUntil)
	if !ok || keyErr != nil || timeErr != nil || !now.Before(expiry) || claim.Domain != r.Domain || claim.Audience != policy.ServiceDOI ||
		claim.SourceKey != input.SourceKey || claim.SubjectDOI != r.Actor || (input.SubjectDOI != "" && input.SubjectDOI != r.Actor) ||
		!slices.Contains(trust.Sources[input.SourceSystem], input.IDScheme) || !verifySignature(key, subjectProofBytes(claim), proof.Signature) {
		return SubjectAssociation{}, false, ErrScopeDenied
	}
	id, exists := s.Identities[r.Actor]
	derived := sha256.Sum256([]byte(r.Domain + "\n" + claim.PublicKey))
	if (exists && (id.Kind != "user" || id.PublicKey != claim.PublicKey)) ||
		(!exists && (input.SubjectDOI != "" || r.Actor != "subject-"+hex.EncodeToString(derived[:16])+".uid")) {
		return SubjectAssociation{}, false, ErrScopeDenied
	}
	// Compare and bind the full source key, independent of caller and issuer.
	recordID := input.SourceKey.IndexKey()
	if old, ok := s.SubjectAssociations[recordID]; ok {
		if old.SubjectDOI != r.Actor {
			return SubjectAssociation{}, false, ErrRequestConflict
		}
		return old, false, nil
	}
	ref := policy.ref(SubjectAssociationsPath, recordID)
	record := SubjectAssociation{SubjectDOI: r.Actor, Ref: ref, IssuerDOI: policy.ServiceDOI,
		Scope: AssociationScope{SourceSystem: input.SourceSystem, IDScheme: input.IDScheme,
			NativeID: input.NativeID, SourceIssuer: claim.Issuer}}
	if !exists {
		s.Identities[r.Actor] = Identity{ID: r.Actor, PublicKey: claim.PublicKey, Kind: "user", CreatedAt: now.Unix()}
	}
	if s.SubjectAssociations == nil {
		s.SubjectAssociations = make(map[string]SubjectAssociation)
	}
	s.SubjectAssociations[recordID] = record
	return record, true, nil
}

func validateTrustedIssuers(issuers map[string]SubjectIssuer) bool {
	for name, issuer := range issuers {
		_, err := decodeKey(issuer.PublicKey)
		if !ValidResourceDOI(name) || err != nil || len(issuer.Sources) == 0 {
			return false
		}
		for source, schemes := range issuer.Sources {
			if !validSource(source) || len(schemes) == 0 || slices.ContainsFunc(schemes, func(s string) bool { return !validScheme(s) }) {
				return false
			}
		}
	}
	return true
}
