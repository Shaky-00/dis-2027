package backend

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

type GrantRuleEngine interface {
	Accepts(string) bool
	Evaluate(context.Context, domain.GrantPolicyEvaluation) (bool, error)
}

func (d Development) PolicyChangesEnabled() bool {
	return d.RuleEngine != nil && d.DirectPolicy != nil && d.ResourceChangesEnabled()
}

var errNeedPolicyEvaluation = errors.New("evaluate the validated grant outside the store lock")

func (d Development) ruleChecks(ctx context.Context, r domain.Request) (domain.RuleChecks, error) {
	if d.RuleEngine == nil {
		return domain.RuleChecks{}, nil
	}
	checks := domain.RuleChecks{Accepts: d.RuleEngine.Accepts}
	if r.Operation != domain.DecideAuthorization || r.Parameters.Decision == nil || r.Parameters.Decision.Decision != "approve" {
		return checks, nil
	}
	state, err := d.Store.View()
	if err != nil {
		return checks, err
	}
	var requested domain.GrantPolicyEvaluation
	// Run the existing validation on a detached view. For a governed grant,
	// stop at the policy gate before writing even to the detached view.
	_, err = domain.ApplyDirect(&state, r, time.Now(), d.DirectPolicy, d.ResourcePolicy, domain.RuleChecks{
		Authorize: func(evaluation domain.GrantPolicyEvaluation) error {
			requested = evaluation
			return errNeedPolicyEvaluation
		},
	})
	if !errors.Is(err, errNeedPolicyEvaluation) {
		return checks, err
	}
	allowed, err := d.RuleEngine.Evaluate(ctx, requested)
	if err != nil {
		return checks, err
	}
	checks.Authorize = func(current domain.GrantPolicyEvaluation) error {
		// A policy change creates a new Policy_Ref even if it selects the same
		// Rule_Ref. The store commit must use exactly the evaluated assignment.
		if !reflect.DeepEqual(current, requested) {
			return domain.ErrPolicyUnavailable
		}
		if !allowed {
			return domain.ErrScopeDenied
		}
		return nil
	}
	return checks, nil
}
