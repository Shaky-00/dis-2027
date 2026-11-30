package domain

import (
	"slices"
	"strings"
	"time"
)

type AuthorizationScope struct {
	Actions    []string `json:"Actions"`
	Fields     []string `json:"Fields,omitempty"`
	Executors  []string `json:"Executors,omitempty"`
	Recipients []string `json:"Recipients,omitempty"`
}

func (s *AuthorizationScope) UnmarshalJSON(raw []byte) error {
	type scope AuthorizationScope
	var decoded scope
	if err := decodeDirectJSON(raw, &decoded); err != nil || decoded.Actions == nil ||
		(decoded.Fields != nil && len(decoded.Fields) == 0) ||
		(decoded.Executors != nil && len(decoded.Executors) == 0) ||
		(decoded.Recipients != nil && len(decoded.Recipients) == 0) {
		return ErrInvalid
	}
	*s = AuthorizationScope(decoded)
	return nil
}

type UseContext struct {
	Purpose string `json:"Use_Purpose"`
	TaskID  string `json:"Task_ID,omitempty"`
}

type ApplicationInput struct {
	DataDOI        string              `json:"Data_DOI"`
	DU             string              `json:"DU_DOI"`
	Executor       string              `json:"Executor_DOI"`
	Recipient      string              `json:"Recipient_DOI"`
	Scope          AuthorizationScope  `json:"Scope"`
	Context        UseContext          `json:"Use_Context"`
	ValidUntil     string              `json:"Valid_Until,omitempty"`
	DelegableScope *AuthorizationScope `json:"Delegable_Scope,omitempty"`
	EvidenceRefs   []string            `json:"Evidence_Refs,omitempty"`
}

type ApplicationRecord struct {
	Ref        string              `json:"Application_Ref"`
	Input      ApplicationInput    `json:"request"`
	Controller string              `json:"controller"`
	State      AuthorizationStatus `json:"Application_State"`
	GrantID    string              `json:"grant_id,omitempty"`
	Reason     string              `json:"Reason,omitempty"`
}

func requestAuthorization(s *State, r Request, id string, now time.Time, policy *DirectPolicy) (DirectResult, error) {
	in := r.Parameters.Application
	if in == nil || !ValidResourceDOI(in.DataDOI) || !ValidResourceDOI(in.DU) ||
		!ValidResourceDOI(in.Executor) || !ValidResourceDOI(in.Recipient) || !in.Context.valid() {
		return DirectResult{}, ErrInvalid
	}
	if in.DU != r.Actor || in.Executor != r.Actor || in.Recipient != r.Actor {
		return DirectResult{}, ErrScopeDenied
	}
	if len(in.EvidenceRefs) != 0 {
		return DirectResult{}, ErrUnsupportedConstraint
	}
	if in.DelegableScope != nil {
		if err := validateDelegableScope(*in.DelegableScope); err != nil {
			return DirectResult{}, err
		}
	}
	if err := in.Scope.validate(in.Executor, in.Recipient); err != nil {
		return DirectResult{}, err
	}
	if _, err := futureExpiry(in.ValidUntil, now); err != nil {
		return DirectResult{}, err
	}
	d := s.Data[in.DataDOI]
	if _, err := resourceView(d, r.Actor); err != nil {
		return DirectResult{}, err
	}
	if s.Applications == nil {
		s.Applications = make(map[string]ApplicationRecord)
	}
	ref := policy.ref(ApplicationsPath, id)
	s.Applications[id] = ApplicationRecord{Ref: ref, Input: *in, Controller: d.OwnerID, State: AuthorizationPending}
	return DirectResult{ApplicationRef: ref, ApplicationState: AuthorizationPending}, nil
}

// Active delegation requires named downstream executors and recipients.
func validateDelegableScope(scope AuthorizationScope) error {
	if scope.Actions == nil || slices.ContainsFunc(scope.Actions, func(action string) bool { return !scopeText(action) }) ||
		slices.ContainsFunc(scope.Fields, func(field string) bool { return !scopeText(field) }) {
		return ErrInvalid
	}
	if slices.ContainsFunc(scope.Executors, func(id string) bool { return !ValidResourceDOI(id) }) ||
		slices.ContainsFunc(scope.Recipients, func(id string) bool { return !ValidResourceDOI(id) }) {
		return ErrInvalid
	}
	if len(scope.Actions) != 0 && (len(scope.Executors) == 0 || len(scope.Recipients) == 0) {
		return ErrInvalid
	}
	return nil
}

// Empty actions remove every permission. For an active scope, omitting a
// bounded list would expand it, including the list of fields.
func scopeWithin(retained, original AuthorizationScope) bool {
	return len(retained.Actions) == 0 || (subset(retained.Actions, original.Actions) &&
		retainsWithin(retained.Fields, original.Fields) && retainsWithin(retained.Executors, original.Executors) &&
		retainsWithin(retained.Recipients, original.Recipients))
}

func (c UseContext) valid() bool {
	return scopeText(c.Purpose) && (c.TaskID == "" || scopeText(c.TaskID))
}

func scopeText(value string) bool {
	return validSource(value) && value == strings.TrimSpace(value)
}

func (s AuthorizationScope) validate(executor, recipient string) error {
	if s.Actions == nil || slices.ContainsFunc(s.Actions, func(action string) bool { return !scopeText(action) }) ||
		slices.ContainsFunc(s.Fields, func(field string) bool { return !scopeText(field) }) {
		return ErrInvalid
	}
	// This profile has one executor and one recipient. Explicit sets may only name them.
	if slices.ContainsFunc(s.Executors, func(id string) bool { return id != executor }) ||
		slices.ContainsFunc(s.Recipients, func(id string) bool { return id != recipient }) {
		return ErrUnsupportedConstraint
	}
	return nil
}

func futureExpiry(value string, now time.Time) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	expiry, err := time.Parse(time.RFC3339, value)
	if err != nil || !expiry.After(now) {
		return time.Time{}, ErrInvalid
	}
	return expiry, nil
}
