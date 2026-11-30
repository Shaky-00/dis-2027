package domain

import (
	"encoding/json"
	"errors"
	"time"
)

const ChangePolicy = "dip.policy.change"

var ErrPolicyUnavailable = errors.New("authorization policy unavailable")

type PolicyChangeInput struct {
	DataDOI         string          `json:"Data_DOI"`
	ManagementBasis string          `json:"Management_Basis_Ref"`
	EffectiveAt     string          `json:"Effective_At"`
	RuleRef         string          `json:"Rule_Ref,omitempty"`
	Rule            json.RawMessage `json:"Rule,omitempty"`
}

type PolicyRecord struct {
	Ref             string `json:"Policy_Ref"`
	RuleRef         string `json:"Rule_Ref"`
	ManagementBasis string `json:"Management_Basis_Ref"`
	EffectiveAt     string `json:"Effective_At"`
}

type RuleSubject struct {
	DOI  string `json:"doi"`
	Kind string `json:"kind"`
}

type GrantPolicyInput struct {
	Decider        RuleSubject `json:"decider"`
	Subject        RuleSubject `json:"subject"`
	Grant          GrantSpec   `json:"grant"`
	ApplicationRef string      `json:"application_ref,omitempty"`
}

type GrantPolicyEvaluation struct {
	Policy PolicyRecord
	Input  GrantPolicyInput
}

type RuleChecks struct {
	Accepts   func(string) bool
	Authorize func(GrantPolicyEvaluation) error
}

func changePolicy(s *State, r Request, id string, now time.Time, policy *DirectPolicy, resources *ResourcePolicy, accepts func(string) bool) (DirectResult, error) {
	in := r.Parameters.PolicyChange
	if in == nil || !ValidResourceDOI(in.DataDOI) || !validHTTPSReference(in.ManagementBasis) ||
		(in.RuleRef == "") == (in.Rule == nil) {
		return DirectResult{}, ErrInvalid
	}
	due, err := time.Parse(time.RFC3339Nano, in.EffectiveAt)
	if err != nil {
		return DirectResult{}, ErrInvalid
	}
	d := s.Data[in.DataDOI]
	if d.Resource == nil {
		return DirectResult{}, ErrNotFound
	}
	if err := verifyDecisionAuthority(d, s.Identities[r.Actor], in.ManagementBasis, resources); err != nil {
		return DirectResult{}, err
	}
	if due.After(now) || in.Rule != nil {
		return DirectResult{}, ErrUnsupportedConstraint
	}
	if !validHTTPSReference(in.RuleRef) {
		return DirectResult{}, ErrInvalid
	}
	if accepts == nil {
		return DirectResult{}, ErrPolicyUnavailable
	}
	if !accepts(in.RuleRef) {
		return DirectResult{}, ErrUnsupportedConstraint
	}
	if s.Policies == nil {
		s.Policies = make(map[string]PolicyRecord)
	}
	record := PolicyRecord{Ref: policy.ref("/policies", id), RuleRef: in.RuleRef, ManagementBasis: in.ManagementBasis, EffectiveAt: timestamp(now)}
	s.Policies[in.DataDOI] = record
	return DirectResult{PolicyRef: record.Ref, PolicyState: "applied", EffectiveAt: record.EffectiveAt}, nil
}
