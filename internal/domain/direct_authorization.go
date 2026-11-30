package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
)

const (
	AssociateSubject     = "dip.subject.associate"
	RequestAuthorization = "dip.application.request"
	DecideAuthorization  = "dip.authorization.decide"
	ReadAssociation      = "dip.association.get"
	ReadApplication      = "dip.application.get"
	ReadGrant            = "dip.grant.get"
	ChangeGrant          = "dip.grant.change"
	ReadGrantChange      = "dip.grant-change.get"

	SubjectAssociationsPath = "/subject-associations"
	ApplicationsPath        = "/authorization-requests"
	DecisionsPath           = "/authorization-decisions"
	GrantsPath              = "/grants"
	GrantChangesPath        = "/grant-state-changes"
)

var ErrDirectUnavailable = errors.New("direct authorization unavailable")

type SubjectIssuer struct {
	PublicKey string              `json:"public_key"`
	Sources   map[string][]string `json:"sources"`
}

// DirectPolicy is the file deployment's issuer and public reference configuration.
type DirectPolicy struct {
	ReferenceBase   string                   `json:"reference_base"`
	ServiceDOI      string                   `json:"-"`
	SigningBasisRef string                   `json:"signing_basis_ref"`
	Issuers         map[string]SubjectIssuer `json:"issuers"`
}

func ParseDirectPolicy(raw []byte, serviceDOI string) (*DirectPolicy, error) {
	var p DirectPolicy
	if decodeDirectJSON(raw, &p) != nil {
		return nil, errors.New("invalid direct authorization configuration")
	}
	u, err := url.Parse(p.ReferenceBase)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") ||
		u.ForceQuery || u.RawQuery != "" || strings.Contains(p.ReferenceBase, "#") ||
		(u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())) {
		return nil, errors.New("reference_base must be an HTTPS origin or a loopback HTTP origin")
	}
	if !ValidResourceDOI(serviceDOI) || !validHTTPSReference(p.SigningBasisRef) || !validateTrustedIssuers(p.Issuers) {
		return nil, errors.New("invalid service DOI, signing_basis_ref or trusted issuer scope")
	}
	p.ReferenceBase = strings.TrimSuffix(p.ReferenceBase, "/")
	p.ServiceDOI = serviceDOI
	return &p, nil
}

func decodeDirectJSON(raw []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}

func (p *DirectPolicy) ref(path, id string) string { return p.ReferenceBase + path + "/" + id }

func recordHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func validRecordID(id string) bool {
	_, err := hex.DecodeString(id)
	return len(id) == sha256.Size*2 && err == nil && id == strings.ToLower(id)
}

func IsDirectMutation(op string) bool {
	return op == AssociateSubject || op == RequestAuthorization || op == DecideAuthorization || op == DelegateGrant || op == ChangeGrant || op == ChangePolicy
}

type DirectResult struct {
	Association      *SubjectAssociation `json:",omitempty"`
	Created          bool                `json:",omitempty"`
	ApplicationRef   string              `json:"Application_Ref,omitempty"`
	ApplicationState AuthorizationStatus `json:"Application_State,omitempty"`
	GrantRef         string              `json:"Grant_Ref,omitempty"`
	GrantState       string              `json:"Grant_State,omitempty"`
	ChangeRef        string              `json:"Change_Ref,omitempty"`
	ChangeState      string              `json:"Change_State,omitempty"`
	PolicyRef        string              `json:"Policy_Ref,omitempty"`
	PolicyState      string              `json:"Policy_State,omitempty"`
	Grant            *GrantRecord        `json:"Grant_Record,omitempty"`
	StatusSource     string              `json:"Status_Source,omitempty"`
	AsOf             string              `json:"As_Of,omitempty"`
	EffectiveAt      string              `json:"Effective_At,omitempty"`
	EffectiveScope   *AuthorizationScope `json:"Effective_Scope,omitempty"`
	Reason           string              `json:"Reason,omitempty"`
}

func ApplyDirect(s *State, r Request, now time.Time, policy *DirectPolicy, resources *ResourcePolicy, rules RuleChecks) (Result, error) {
	if policy == nil {
		return Result{}, ErrDirectUnavailable
	}
	if !ValidDIPRequestID(r.RequestID) || !IsDirectMutation(r.Operation) {
		return Result{}, ErrInvalid
	}
	if !ValidResourceDOI(r.Actor) || r.Domain != s.Domain || !fresh(r.Timestamp, now.Unix()) {
		return Result{}, ErrAuthentication
	}
	var proof SubjectProof
	if r.Operation == AssociateSubject {
		var err error
		proof, err = authenticateAssociation(*s, r)
		if err != nil {
			return Result{}, err
		}
	} else if _, err := resourceReader(*s, r, now.Unix()); err != nil {
		return Result{}, err
	}
	if r.Operation != AssociateSubject && resources == nil {
		return Result{}, ErrDirectUnavailable
	}
	key, fingerprint, err := directReceiptIdentity(r)
	if err != nil {
		return Result{}, err
	}
	if old, ok := s.Receipts[key]; ok {
		if old.Digest != fingerprint {
			return Result{}, ErrRequestConflict
		}
		return old.Result, nil
	}

	id := recordHash(key)
	var out DirectResult
	switch r.Operation {
	case AssociateSubject:
		var association SubjectAssociation
		association, out.Created, err = associateSubject(s, r, proof, now, policy)
		out.Association = &association
	case RequestAuthorization:
		out, err = requestAuthorization(s, r, id, now, policy)
	case DecideAuthorization:
		out, err = decideAuthorization(s, r, id, now, policy, resources, rules.Authorize)
	case DelegateGrant:
		out, err = delegateGrant(s, r, id, now, policy)
	case ChangeGrant:
		out, err = changeGrantState(s, r, id, now, policy, resources)
	case ChangePolicy:
		out, err = changePolicy(s, r, id, now, policy, resources, rules.Accepts)
	}
	if err != nil {
		return Result{}, err
	}
	s.Sequence++
	result := Result{RequestID: r.RequestID, Operation: r.Operation, ObjectID: id, Sequence: s.Sequence, CommittedAt: now.Unix(), Direct: &out}
	s.Receipts[key] = Receipt{Actor: r.Actor, Digest: fingerprint, Result: result}
	return result, nil
}

func directReceiptIdentity(r Request) (key, fingerprint string, err error) {
	r.Timestamp = 0
	message, err := SigningBytes(r)
	return r.Actor + "|" + r.Operation + "|" + recordHash(r.RequestID), recordHash(string(message)), err
}

func authenticateAssociation(s State, r Request) (SubjectProof, error) {
	proof, pub, err := subjectProof(r)
	if err != nil {
		return SubjectProof{}, err
	}
	if existing, ok := s.Identities[r.Actor]; ok && existing.PublicKey != proof.Claim.PublicKey {
		return SubjectProof{}, ErrAuthentication
	}
	message, err := SigningBytes(r)
	if err != nil || !verifySignature(pub, message, r.Signature) {
		return SubjectProof{}, ErrAuthentication
	}
	return proof, nil
}

func LookupDirect(s State, r Request, now time.Time, policy *DirectPolicy) (DirectResult, error) {
	if policy == nil {
		return DirectResult{}, ErrDirectUnavailable
	}
	if !ValidDIPRequestID(r.RequestID) || !validRecordID(r.Parameters.RecordID) {
		return DirectResult{}, ErrInvalid
	}
	actor, err := resourceReader(s, r, now.Unix())
	if err != nil || actor == "" {
		return DirectResult{}, ErrAuthentication
	}
	id := r.Parameters.RecordID
	switch r.Operation {
	case ReadAssociation:
		if record, ok := s.SubjectAssociations[id]; ok && record.SubjectDOI == actor {
			return DirectResult{Association: &record}, nil
		}
	case ReadApplication:
		if app, ok := s.Applications[id]; ok && (app.Input.DU == actor || app.Controller == actor) {
			out := DirectResult{ApplicationRef: app.Ref, ApplicationState: app.State, Reason: app.Reason}
			if app.State == AuthorizationApproved {
				grant, ok := s.Grants[app.GrantID]
				if !ok {
					return DirectResult{}, ErrDirectUnavailable
				}
				out.GrantRef, out.GrantState = grant.Ref, grant.state(now)
			}
			return out, nil
		}
	case ReadGrant:
		if record, ok := s.Grants[id]; ok && record.visibleTo(s, actor) {
			if record.DeciderDOI != actor {
				record.PolicyRef, record.RuleRef = "", ""
			}
			out := DirectResult{GrantRef: record.Ref, GrantState: record.state(now), Grant: &record.GrantRecord, StatusSource: record.Ref,
				AsOf: timestamp(now), EffectiveAt: record.EffectiveAt}
			if record.ParentRef != "" && out.GrantState == "active" {
				if scope, err := effectiveGrantScope(s, record, now); err == nil {
					out.EffectiveScope = &scope
				}
			}
			return out, nil
		}
	case ReadGrantChange:
		if change, ok := s.GrantChanges[id]; ok && (change.Controller == actor || change.Holder == actor) {
			return change.result(), nil
		}
	}
	return DirectResult{}, ErrNotFound
}

func timestamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
