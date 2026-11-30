package domain

import (
	"slices"
	"strings"
	"time"
)

type DecisionInput struct {
	Decision       string     `json:"Decision"`
	BasisRef       string     `json:"Decision_Basis_Ref"`
	ApplicationRef string     `json:"Application_Ref,omitempty"`
	GrantSpec      *GrantSpec `json:"Grant_Spec,omitempty"`
	Reason         string     `json:"Reason,omitempty"`
}

type GrantSpec struct {
	DataDOI        string              `json:"Data_DOI"`
	DU             string              `json:"DU_DOI"`
	Scope          AuthorizationScope  `json:"Scope"`
	Executor       string              `json:"Executor_DOI,omitempty"`
	Recipient      string              `json:"Recipient_DOI,omitempty"`
	Context        *UseContext         `json:"Use_Context,omitempty"`
	ValidFrom      string              `json:"Valid_From,omitempty"`
	ValidUntil     string              `json:"Valid_Until,omitempty"`
	DelegableScope *AuthorizationScope `json:"Delegable_Scope,omitempty"`
	TermsRef       string              `json:"Terms_Ref,omitempty"`
}

type GrantRecord struct {
	GrantSpec
	DeciderDOI    string `json:"Decider_DOI"`
	IssuerDOI     string `json:"Issuer_DOI"`
	DecisionBasis string `json:"Decision_Basis_Ref"`
	SigningBasis  string `json:"Signing_Basis_Ref"`
	PolicyRef     string `json:"Policy_Ref,omitempty"`
	RuleRef       string `json:"Rule_Ref,omitempty"`
	ParentRef     string `json:"Parent_Grant_Ref,omitempty"`
}

type StoredGrant struct {
	Ref         string `json:"Grant_Ref"`
	EffectiveAt string `json:"Effective_At"`
	Revoked     bool   `json:"revoked,omitempty"`
	GrantRecord
}

func (g StoredGrant) state(now time.Time) string {
	if g.Revoked {
		return "revoked"
	}
	if g.ValidFrom != "" {
		from, err := time.Parse(time.RFC3339, g.ValidFrom)
		if err != nil || now.Before(from) {
			return "unknown"
		}
	}
	if g.ValidUntil != "" {
		until, err := time.Parse(time.RFC3339, g.ValidUntil)
		if err != nil {
			return "unknown"
		}
		if !now.Before(until) {
			return "expired"
		}
	}
	return "active"
}

func findGrant(s State, ref string) (string, StoredGrant, bool) {
	id := ref[strings.LastIndex(ref, "/")+1:]
	grant, ok := s.Grants[id]
	return id, grant, ok && validRecordID(id) && grant.Ref == ref
}

func (g StoredGrant) visibleTo(s State, actor string) bool {
	return g.DU == actor || g.DeciderDOI == actor ||
		(g.ParentRef != "" && s.Data[g.DataDOI].OwnerID == actor)
}

func decideAuthorization(s *State, r Request, id string, now time.Time, policy *DirectPolicy, resources *ResourcePolicy, authorize func(GrantPolicyEvaluation) error) (DirectResult, error) {
	in := r.Parameters.Decision
	if in == nil || !validHTTPSReference(in.BasisRef) || len(in.Reason) > 1024 ||
		(in.Decision != "approve" && in.Decision != "reject") ||
		(in.Decision == "approve") != (in.GrantSpec != nil) {
		return DirectResult{}, ErrInvalid
	}
	var applicationID string
	var app ApplicationRecord
	var dataID string
	if in.ApplicationRef != "" {
		var ok bool
		applicationID, app, ok = findApplication(s, in.ApplicationRef)
		if !ok || (r.Actor != app.Controller && r.Actor != app.Input.DU) {
			return DirectResult{}, ErrNotFound
		}
		dataID = app.Input.DataDOI
	} else {
		if in.GrantSpec == nil {
			return DirectResult{}, ErrInvalid
		}
		dataID = in.GrantSpec.DataDOI
	}
	if !ValidResourceDOI(dataID) {
		return DirectResult{}, ErrInvalid
	}
	d := s.Data[dataID]
	if applicationID == "" {
		if _, err := resourceView(d, r.Actor); err != nil {
			return DirectResult{}, err
		}
	} else if d.Resource == nil {
		return DirectResult{}, ErrNotFound
	}
	if err := verifyDecisionAuthority(d, s.Identities[r.Actor], in.BasisRef, resources); err != nil {
		return DirectResult{}, err
	}
	if applicationID != "" && app.State != AuthorizationPending {
		return DirectResult{}, ErrRequestConflict
	}
	out := DirectResult{ApplicationRef: app.Ref, Reason: in.Reason}
	if in.Decision == "reject" {
		app.State, app.Reason = AuthorizationRejected, in.Reason
		s.Applications[applicationID] = app
		out.ApplicationState = app.State
		return out, nil
	}
	spec, expiry, err := validateGrant(*in.GrantSpec, now)
	if err != nil {
		return DirectResult{}, err
	}
	subject, exists := s.Identities[spec.DU]
	if !exists {
		return DirectResult{}, ErrNotFound
	}
	if applicationID != "" && !withinApplication(spec, expiry, app.Input) {
		return DirectResult{}, ErrScopeDenied
	}
	var verifiedPolicy PolicyRecord
	if active, exists := s.Policies[dataID]; exists {
		if authorize == nil {
			return DirectResult{}, ErrPolicyUnavailable
		}
		decider := s.Identities[r.Actor]
		check := GrantPolicyEvaluation{Policy: active, Input: GrantPolicyInput{
			Decider: RuleSubject{DOI: decider.ID, Kind: decider.Kind}, Subject: RuleSubject{DOI: subject.ID, Kind: subject.Kind},
			Grant: spec, ApplicationRef: in.ApplicationRef,
		}}
		if err := authorize(check); err != nil {
			return DirectResult{}, err
		}
		verifiedPolicy = active
	}
	ref := policy.ref(GrantsPath, id)
	record := GrantRecord{GrantSpec: spec, DeciderDOI: r.Actor, IssuerDOI: policy.ServiceDOI,
		DecisionBasis: in.BasisRef, SigningBasis: policy.SigningBasisRef,
		PolicyRef: verifiedPolicy.Ref, RuleRef: verifiedPolicy.RuleRef}
	if s.Grants == nil {
		s.Grants = make(map[string]StoredGrant)
	}
	s.Grants[id] = StoredGrant{Ref: ref, EffectiveAt: timestamp(now), GrantRecord: record}
	if applicationID != "" {
		app.State, app.GrantID, app.Reason = AuthorizationApproved, id, in.Reason
		s.Applications[applicationID] = app
		out.ApplicationState = app.State
	}
	out.GrantRef, out.GrantState, out.Grant = ref, "active", &record
	return out, nil
}

func findApplication(s *State, ref string) (string, ApplicationRecord, bool) {
	// Match the stored reference exactly. Retain already issued references after a base change.
	id := ref[strings.LastIndex(ref, "/")+1:]
	if validRecordID(id) {
		if app, ok := s.Applications[id]; ok && app.Ref == ref {
			return id, app, true
		}
	}
	return "", ApplicationRecord{}, false
}

func verifyDecisionAuthority(d DataIdentifier, identity Identity, basisRef string, resources *ResourcePolicy) error {
	binding, err := resourceBinding(identity, &ResourceChange{ControlBasisRef: basisRef}, resources)
	if err != nil {
		return err
	}
	if identity.ID != d.OwnerID || basisRef != d.Resource.ControlBasisRef ||
		binding.SourceSystem != d.Resource.SourceSystem || (binding.DataDOI != "" && binding.DataDOI != d.ID) ||
		!strings.HasSuffix(d.ID, "."+resources.DataZone) {
		return ErrScopeDenied
	}
	return nil
}

func validateGrant(spec GrantSpec, now time.Time) (GrantSpec, time.Time, error) {
	if !ValidResourceDOI(spec.DataDOI) || !ValidResourceDOI(spec.DU) || (spec.Context != nil && !spec.Context.valid()) {
		return GrantSpec{}, time.Time{}, ErrInvalid
	}
	if spec.TermsRef != "" ||
		(spec.Executor != "" && spec.Executor != spec.DU) || (spec.Recipient != "" && spec.Recipient != spec.DU) {
		return GrantSpec{}, time.Time{}, ErrUnsupportedConstraint
	}
	spec.Executor, spec.Recipient = spec.DU, spec.DU
	if spec.DelegableScope != nil {
		if err := validateDelegableScope(*spec.DelegableScope); err != nil {
			return GrantSpec{}, time.Time{}, err
		}
	}
	if err := spec.Scope.validate(spec.Executor, spec.Recipient); err != nil {
		return GrantSpec{}, time.Time{}, err
	}
	if spec.ValidFrom != "" {
		start, err := time.Parse(time.RFC3339, spec.ValidFrom)
		if err != nil {
			return GrantSpec{}, time.Time{}, ErrInvalid
		}
		if start.After(now) {
			return GrantSpec{}, time.Time{}, ErrUnsupportedConstraint
		}
		spec.ValidFrom = timestamp(start)
	}
	expiry, err := futureExpiry(spec.ValidUntil, now)
	if err == nil && !expiry.IsZero() {
		spec.ValidUntil = timestamp(expiry)
	}
	return spec, expiry, err
}

func withinApplication(spec GrantSpec, expiry time.Time, app ApplicationInput) bool {
	if spec.DataDOI != app.DataDOI || spec.DU != app.DU || spec.Executor != app.Executor || spec.Recipient != app.Recipient ||
		spec.Context == nil || spec.Context.Purpose != app.Context.Purpose ||
		(app.Context.TaskID != "" && spec.Context.TaskID != app.Context.TaskID) ||
		!subset(spec.Scope.Actions, app.Scope.Actions) ||
		(len(app.Scope.Fields) != 0 && (len(spec.Scope.Fields) == 0 || !subset(spec.Scope.Fields, app.Scope.Fields))) {
		return false
	}
	if spec.DelegableScope != nil && (app.DelegableScope == nil || !scopeWithin(*spec.DelegableScope, *app.DelegableScope)) {
		return false
	}
	if app.ValidUntil != "" {
		deadline, err := time.Parse(time.RFC3339, app.ValidUntil)
		return err == nil && !expiry.IsZero() && !expiry.After(deadline)
	}
	return true
}

func subset(items, allowed []string) bool {
	return !slices.ContainsFunc(items, func(item string) bool { return !slices.Contains(allowed, item) })
}
