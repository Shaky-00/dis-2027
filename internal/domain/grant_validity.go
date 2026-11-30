package domain

import (
	"slices"
	"time"
)

type grantValidity struct {
	State       string
	Scope       AuthorizationScope
	EffectiveAt string
}

// effectiveGrant applies the same current parent/child assessment to status and release.
func effectiveGrant(s State, grant StoredGrant, now time.Time) grantValidity {
	local := grantValidity{State: grant.state(now), Scope: grant.Scope, EffectiveAt: grant.EffectiveAt}
	if grant.ParentRef == "" || local.State == "revoked" {
		return local
	}
	_, parent, ok := findGrant(s, grant.ParentRef)
	if !ok || parent.ParentRef != "" || parent.DataDOI != grant.DataDOI || parent.DU != grant.DeciderDOI ||
		parent.IssuerDOI != grant.IssuerDOI || grant.DecisionBasis != parent.Ref || parent.TermsRef != "" {
		return grantValidity{State: "unknown"}
	}
	if parentTime, err := time.Parse(time.RFC3339Nano, parent.EffectiveAt); err == nil {
		if childTime, err := time.Parse(time.RFC3339Nano, local.EffectiveAt); err == nil && parentTime.After(childTime) {
			local.EffectiveAt = parent.EffectiveAt
		}
	}
	switch state := parent.state(now); state {
	case "revoked", "unknown":
		local.State = state
		return local
	case "expired":
		if local.State == "active" {
			local.State = state
		}
		return local
	}
	if local.State != "active" {
		return local
	}
	delegable := parent.DelegableScope
	if delegable == nil || !slices.Contains(delegable.Executors, grant.Executor) || !slices.Contains(delegable.Recipients, grant.Recipient) {
		local.State = "revoked"
		return local
	}
	local.Scope.Actions = commonMembers(grant.Scope.Actions, delegable.Actions)
	if len(grant.Scope.Fields) != 0 && len(delegable.Fields) != 0 {
		local.Scope.Fields = commonMembers(grant.Scope.Fields, delegable.Fields)
		if len(local.Scope.Fields) == 0 {
			local.State = "revoked"
		}
	} else if len(delegable.Fields) != 0 {
		local.Scope.Fields = delegable.Fields
	}
	local.Scope.Executors, local.Scope.Recipients = []string{grant.Executor}, []string{grant.Recipient}
	if len(local.Scope.Actions) == 0 {
		local.State = "revoked"
	}
	return local
}

func commonMembers(left, right []string) []string {
	var shared []string
	for _, value := range left {
		if slices.Contains(right, value) {
			shared = append(shared, value)
		}
	}
	return shared
}
