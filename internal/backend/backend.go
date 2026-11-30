package backend

import (
	"context"
	"time"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"github.com/han-ry19/DIS-reconstruct/internal/resource"
)

type Backend interface {
	Submit(domain.Request) (domain.Result, error)
	View() (domain.State, error)
	Name() string
}
type Development struct {
	Store           domain.Store
	ResourcePolicy  *domain.ResourcePolicy
	DirectPolicy    *domain.DirectPolicy
	ResourceContent resource.ObjectReader
	RuleEngine      GrantRuleEngine
}

func (d Development) Submit(r domain.Request) (domain.Result, error) {
	return d.SubmitContext(context.Background(), r)
}

func (d Development) SubmitContext(ctx context.Context, r domain.Request) (domain.Result, error) {
	rules, err := d.ruleChecks(ctx, r)
	if err != nil {
		return domain.Result{}, err
	}
	return d.Store.Update(func(s *domain.State) (domain.Result, error) {
		if domain.IsDirectMutation(r.Operation) {
			return domain.ApplyDirect(s, r, time.Now(), d.DirectPolicy, d.ResourcePolicy, rules)
		}
		return domain.ApplyWithResourcePolicy(s, r, time.Now().Unix(), d.ResourcePolicy)
	})
}

func (d Development) DirectCapabilities() (base string, associations, authorization bool) {
	if d.Store == nil || d.DirectPolicy == nil {
		return "", false, false
	}
	return d.DirectPolicy.ReferenceBase, len(d.DirectPolicy.Issuers) > 0, d.ResourceChangesEnabled()
}

func (d Development) LookupDirect(r domain.Request) (domain.DirectResult, error) {
	if d.DirectPolicy == nil {
		return domain.DirectResult{}, domain.ErrDirectUnavailable
	}
	s, err := d.Store.View()
	if err != nil {
		return domain.DirectResult{}, err
	}
	return domain.LookupDirect(s, r, time.Now(), d.DirectPolicy)
}

func (d Development) ResolveResource(r domain.Request) (domain.ResourceResolution, error) {
	s, err := d.Store.View()
	if err != nil {
		return domain.ResourceResolution{}, err
	}
	return domain.ResolveResource(s, r, time.Now().Unix())
}

func (d Development) ResourceChangesEnabled() bool {
	return d.Store != nil && d.ResourcePolicy != nil && len(d.ResourcePolicy.Bindings) != 0
}

func (d Development) SourceResolutionEnabled() bool {
	return d.ResourceChangesEnabled() && d.ResourcePolicy.SourceResolutionEnabled()
}

func (d Development) ResolveSource(r domain.Request) (domain.SourceResolution, error) {
	s, err := d.Store.View()
	if err != nil {
		return domain.SourceResolution{}, err
	}
	return domain.ResolveSource(s, r, time.Now().Unix(), nil)
}
func (d Development) View() (domain.State, error) { return d.Store.View() }
func (d Development) Name() string                { return "file-development" }
