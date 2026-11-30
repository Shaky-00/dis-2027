package domain

import (
	"slices"
	"time"
)

// effectiveGrantScope checks whether the recorded scope is currently usable.
// Losing upstream permissions leaves the child record's own status intact.
func effectiveGrantScope(s State, grant StoredGrant, now time.Time) (AuthorizationScope, error) {
	if grant.ParentRef == "" || grant.Revoked {
		return grant.Scope, grant.useError(now)
	}
	_, parent, ok := findGrant(s, grant.ParentRef)
	if !ok || parent.ParentRef != "" || parent.DataDOI != grant.DataDOI || parent.DU != grant.DeciderDOI ||
		parent.IssuerDOI != grant.IssuerDOI || grant.DecisionBasis != parent.Ref {
		return AuthorizationScope{}, ErrDirectUnavailable
	}
	if err := parent.useError(now); err != nil {
		return AuthorizationScope{}, err
	}
	if parent.TermsRef != "" {
		return AuthorizationScope{}, ErrDirectUnavailable
	}
	if err := grant.useError(now); err != nil {
		return AuthorizationScope{}, err
	}
	delegable := parent.DelegableScope
	if delegable == nil || !slices.Contains(delegable.Executors, grant.Executor) || !slices.Contains(delegable.Recipients, grant.Recipient) {
		return AuthorizationScope{}, ErrScopeDenied
	}
	scope := grant.Scope
	scope.Actions = commonMembers(grant.Scope.Actions, delegable.Actions)
	if len(scope.Actions) == 0 {
		return AuthorizationScope{}, ErrScopeDenied
	}
	if len(grant.Scope.Fields) != 0 && len(delegable.Fields) != 0 {
		scope.Fields = commonMembers(grant.Scope.Fields, delegable.Fields)
		// An empty intersection must never reach projection as unrestricted fields.
		if len(scope.Fields) == 0 {
			return AuthorizationScope{}, ErrScopeDenied
		}
	} else if len(delegable.Fields) != 0 {
		scope.Fields = delegable.Fields
	}
	scope.Executors, scope.Recipients = []string{grant.Executor}, []string{grant.Recipient}
	return scope, nil
}

func (g StoredGrant) useError(now time.Time) error {
	switch g.state(now) {
	case "active":
		return nil
	case "revoked":
		return ErrGrantRevoked
	case "expired":
		return ErrScopeDenied
	default:
		return ErrDirectUnavailable
	}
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
