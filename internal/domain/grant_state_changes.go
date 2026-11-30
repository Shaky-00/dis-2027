package domain

import "time"

type GrantChangeInput struct {
	GrantRef       string              `json:"Grant_Ref"`
	Action         string              `json:"Change_Action"`
	BasisRef       string              `json:"Decision_Basis_Ref"`
	EffectiveAt    string              `json:"Effective_At"`
	Scope          *AuthorizationScope `json:"Scope,omitempty"`
	DelegableScope *AuthorizationScope `json:"Delegable_Scope,omitempty"`
}

type GrantChangeRecord struct {
	Ref            string              `json:"Change_Ref"`
	GrantRef       string              `json:"Grant_Ref"`
	Action         string              `json:"Change_Action"`
	EffectiveAt    string              `json:"Effective_At"`
	Controller     string              `json:"controller"`
	Holder         string              `json:"holder"`
	BasisRef       string              `json:"decision_basis_ref"`
	Scope          *AuthorizationScope `json:"scope,omitempty"`
	DelegableScope *AuthorizationScope `json:"delegable_scope,omitempty"`
}

func (c GrantChangeRecord) result() DirectResult {
	return DirectResult{ChangeRef: c.Ref, GrantRef: c.GrantRef, ChangeState: "effective", EffectiveAt: c.EffectiveAt}
}

func changeGrantState(s *State, r Request, id string, now time.Time, policy *DirectPolicy, resources *ResourcePolicy) (DirectResult, error) {
	in := r.Parameters.GrantChange
	if in == nil || in.GrantRef == "" || !validHTTPSReference(in.BasisRef) {
		return DirectResult{}, ErrInvalid
	}
	if in.Action != "narrow" && in.Action != "revoke" {
		return DirectResult{}, ErrInvalid
	}
	due, err := time.Parse(time.RFC3339Nano, in.EffectiveAt)
	if err != nil || (in.Action == "revoke" && (in.Scope != nil || in.DelegableScope != nil)) {
		return DirectResult{}, ErrInvalid
	}
	if due.After(now) {
		return DirectResult{}, ErrUnsupportedConstraint
	}
	if in.Action == "narrow" && in.Scope == nil && in.DelegableScope == nil {
		return DirectResult{}, ErrInvalid
	}
	grantID, grant, ok := findGrant(*s, in.GrantRef)
	if !ok || !grant.visibleTo(*s, r.Actor) {
		return DirectResult{}, ErrNotFound
	}
	data := s.Data[grant.DataDOI]
	if data.Resource == nil {
		return DirectResult{}, ErrDirectUnavailable
	}
	if err := verifyDecisionAuthority(data, s.Identities[r.Actor], in.BasisRef, resources); err != nil {
		return DirectResult{}, err
	}
	switch effectiveGrant(*s, grant, now).State {
	case "unknown":
		return DirectResult{}, ErrDirectUnavailable
	case "active":
	default:
		return DirectResult{}, ErrRequestConflict
	}
	if in.Action == "narrow" {
		if err := narrowGrant(&grant, in); err != nil {
			return DirectResult{}, err
		}
	} else {
		grant.Revoked = true
	}
	grant.EffectiveAt = timestamp(now)
	s.Grants[grantID] = grant
	change := GrantChangeRecord{Ref: policy.ref(GrantChangesPath, id), GrantRef: grant.Ref, Action: in.Action,
		EffectiveAt: grant.EffectiveAt, Controller: r.Actor, Holder: grant.DU, BasisRef: in.BasisRef,
		Scope: in.Scope, DelegableScope: in.DelegableScope}
	if s.GrantChanges == nil {
		s.GrantChanges = make(map[string]GrantChangeRecord)
	}
	s.GrantChanges[id] = change
	return change.result(), nil
}

func narrowGrant(grant *StoredGrant, in *GrantChangeInput) error {
	changed := false
	if in.Scope != nil {
		if err := in.Scope.validate(grant.Executor, grant.Recipient); err != nil {
			return err
		}
		if !scopeWithin(*in.Scope, grant.Scope) {
			return ErrScopeDenied
		}
		changed = !scopeWithin(grant.Scope, *in.Scope)
		grant.Scope = *in.Scope
	}
	if in.DelegableScope != nil {
		if err := validateDelegableScope(*in.DelegableScope); err != nil {
			return err
		}
		if grant.DelegableScope == nil || !scopeWithin(*in.DelegableScope, *grant.DelegableScope) {
			return ErrScopeDenied
		}
		changed = changed || !scopeWithin(*grant.DelegableScope, *in.DelegableScope)
		grant.DelegableScope = in.DelegableScope
	}
	if !changed {
		return ErrScopeDenied
	}
	return nil
}

func retainsWithin(retained, original []string) bool {
	return len(original) == 0 || (len(retained) > 0 && subset(retained, original))
}
