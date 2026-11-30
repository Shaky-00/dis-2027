package domain

import "time"

const (
	DelegateGrant   = "dip.grant.delegate"
	DelegationsPath = "/delegations"
)

type DelegationInput struct {
	ParentRef      string              `json:"Parent_Grant_Ref"`
	DU             string              `json:"DU_DOI"`
	Scope          AuthorizationScope  `json:"Scope"`
	BasisRef       string              `json:"Decision_Basis_Ref"`
	Executor       string              `json:"Executor_DOI,omitempty"`
	Recipient      string              `json:"Recipient_DOI,omitempty"`
	Context        *UseContext         `json:"Use_Context,omitempty"`
	ValidUntil     string              `json:"Valid_Until,omitempty"`
	TermsRef       string              `json:"Terms_Ref,omitempty"`
	DelegableScope *AuthorizationScope `json:"Delegable_Scope,omitempty"`
}

func delegateGrant(s *State, r Request, id string, now time.Time, policy *DirectPolicy) (DirectResult, error) {
	in := r.Parameters.Delegation
	if in == nil || in.ParentRef == "" || in.BasisRef == "" || !ValidResourceDOI(in.DU) {
		return DirectResult{}, ErrInvalid
	}
	_, parent, ok := findGrant(*s, in.ParentRef)
	if !ok || parent.IssuerDOI != policy.ServiceDOI || policy.SigningBasisRef == "" {
		return DirectResult{}, ErrDirectUnavailable
	}
	if parent.DU != r.Actor || parent.ParentRef != "" || in.ParentRef != in.BasisRef || in.DU == r.Actor {
		return DirectResult{}, ErrScopeDenied
	}
	switch effectiveGrant(*s, parent, now).State {
	case "revoked":
		return DirectResult{}, ErrGrantRevoked
	case "expired":
		return DirectResult{}, ErrScopeDenied
	case "active":
	default:
		return DirectResult{}, ErrDirectUnavailable
	}
	if in.TermsRef != "" || parent.TermsRef != "" || in.DelegableScope != nil {
		return DirectResult{}, ErrUnsupportedConstraint
	}
	if parent.DelegableScope == nil || len(parent.DelegableScope.Actions) == 0 || len(in.Scope.Actions) == 0 {
		return DirectResult{}, ErrScopeDenied
	}
	if _, exists := s.Identities[in.DU]; !exists {
		return DirectResult{}, ErrNotFound
	}
	spec, expiry, err := validateGrant(GrantSpec{
		DataDOI: parent.DataDOI, DU: in.DU, Scope: in.Scope, Executor: in.Executor,
		Recipient: in.Recipient, Context: in.Context, ValidUntil: in.ValidUntil,
	}, now)
	if err != nil {
		return DirectResult{}, err
	}
	// The spec binds a single executor and recipient even when the optional
	// sets inside Scope are absent. Compare those effective singleton sets.
	requested := spec.Scope
	requested.Executors, requested.Recipients = []string{spec.Executor}, []string{spec.Recipient}
	if !scopeWithin(requested, *parent.DelegableScope) ||
		(parent.Context != nil && (spec.Context == nil || spec.Context.Purpose != parent.Context.Purpose ||
			(parent.Context.TaskID != "" && spec.Context.TaskID != parent.Context.TaskID))) {
		return DirectResult{}, ErrScopeDenied
	}
	if parent.ValidUntil != "" {
		deadline, err := time.Parse(time.RFC3339Nano, parent.ValidUntil)
		if err != nil {
			return DirectResult{}, ErrDirectUnavailable
		}
		if expiry.IsZero() || expiry.After(deadline) {
			return DirectResult{}, ErrScopeDenied
		}
	}
	record := GrantRecord{GrantSpec: spec, DeciderDOI: r.Actor, IssuerDOI: policy.ServiceDOI,
		DecisionBasis: parent.Ref, SigningBasis: policy.SigningBasisRef, ParentRef: parent.Ref}
	ref := policy.ref(GrantsPath, id)
	s.Grants[id] = StoredGrant{Ref: ref, EffectiveAt: timestamp(now), GrantRecord: record}
	return DirectResult{GrantRef: ref, GrantState: "active", Grant: &record}, nil
}
