package domain

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"
)

const AccessData = "dip.data.access"

var (
	ErrGrantRevoked          = errors.New("grant revoked")
	ErrDeliveryDenied        = errors.New("delivery denied")
	ErrHTTPSourceUnavailable = errors.New("configured HTTP source unavailable")
)

// DataAccessScope uses the grant scope fields, with Actions optional for a single read.
type DataAccessScope AuthorizationScope

type DataAccessInput struct {
	DataDOI   string           `json:"Data_DOI"`
	Action    string           `json:"Data_Action"`
	Executor  string           `json:"Executor_DOI"`
	Recipient string           `json:"Recipient_DOI"`
	GrantRef  string           `json:"Grant_Ref"`
	Scope     *DataAccessScope `json:"Scope,omitempty"`
	Context   *UseContext      `json:"Use_Context,omitempty"`
	Params    json.RawMessage  `json:"Params,omitempty"`
}

type DataReleaseRecord struct {
	ExecutionRef string   `json:"Execution_Ref"`
	ReceiptRef   string   `json:"Receipt_Ref"`
	GrantRef     string   `json:"Grant_Ref"`
	DataDOI      string   `json:"Data_DOI"`
	Recipient    string   `json:"Recipient_DOI"`
	Fields       []string `json:"Fields,omitempty"`
	Digest       string   `json:"sha256"`
	PreparedAt   string   `json:"prepared_at"`
}

// AuthorizeDataAccess derives the field selection from the current authoritative grant.
func AuthorizeDataAccess(s State, r Request, now time.Time) ([]string, error) {
	in := r.Parameters.DataAccess
	if r.Operation != AccessData || !ValidDIPRequestID(r.RequestID) || in == nil ||
		!ValidResourceDOI(in.DataDOI) || !ValidResourceDOI(in.Executor) || !ValidResourceDOI(in.Recipient) ||
		in.GrantRef == "" || !scopeText(in.Action) || (in.Context != nil && !in.Context.valid()) {
		return nil, ErrInvalid
	}
	actor, err := resourceReader(s, r, now.Unix())
	if err != nil || actor == "" {
		return nil, ErrAuthentication
	}
	if in.Params != nil {
		return nil, ErrUnsupportedConstraint
	}
	_, grant, ok := findGrant(s, in.GrantRef)
	if !ok || !grant.visibleTo(s, actor) {
		return nil, ErrNotFound
	}
	if actor != grant.DU || actor != in.Executor || grant.Executor != in.Executor || grant.DataDOI != in.DataDOI {
		return nil, ErrScopeDenied
	}
	if in.Recipient != actor || in.Recipient != grant.Recipient || grant.TermsRef != "" {
		return nil, ErrDeliveryDenied
	}
	current := effectiveGrant(s, grant, now)
	switch current.State {
	case "revoked":
		return nil, ErrGrantRevoked
	case "expired":
		return nil, ErrScopeDenied
	case "active":
	default:
		return nil, ErrDirectUnavailable
	}
	data := s.Data[in.DataDOI].Resource
	if data == nil {
		return nil, ErrDirectUnavailable
	}
	if in.Action != "read" || !slices.Contains(current.Scope.Actions, in.Action) ||
		(grant.Context != nil && (in.Context == nil || grant.Context.Purpose != in.Context.Purpose ||
			(grant.Context.TaskID != "" && grant.Context.TaskID != in.Context.TaskID))) ||
		(len(current.Scope.Executors) != 0 && !slices.Contains(current.Scope.Executors, in.Executor)) {
		return nil, ErrScopeDenied
	}
	if declared := data.Descriptor["Data_Actions"]; declared != nil {
		var actions []string
		if json.Unmarshal(declared, &actions) != nil {
			return nil, ErrDirectUnavailable
		}
		if !slices.Contains(actions, in.Action) {
			return nil, ErrScopeDenied
		}
	}
	if len(current.Scope.Recipients) != 0 && !slices.Contains(current.Scope.Recipients, in.Recipient) {
		return nil, ErrDeliveryDenied
	}
	if in.Scope == nil {
		return current.Scope.Fields, nil
	}
	scope := AuthorizationScope(*in.Scope)
	if scope.Actions == nil {
		scope.Actions = []string{in.Action}
	}
	if !slices.Equal(scope.Actions, []string{in.Action}) ||
		(scope.Fields != nil && len(scope.Fields) == 0) ||
		(scope.Executors != nil && len(scope.Executors) == 0) ||
		(scope.Recipients != nil && len(scope.Recipients) == 0) {
		return nil, ErrInvalid
	}
	if !subset(scope.Executors, []string{in.Executor}) {
		return nil, ErrScopeDenied
	}
	if !subset(scope.Recipients, []string{in.Recipient}) {
		return nil, ErrDeliveryDenied
	}
	if err := scope.validate(in.Executor, in.Recipient); err != nil {
		return nil, err
	}
	if len(scope.Fields) == 0 {
		return current.Scope.Fields, nil
	}
	if !retainsWithin(scope.Fields, current.Scope.Fields) {
		return nil, ErrScopeDenied
	}
	return scope.Fields, nil
}

// RecordDataRelease preserves the execution across retries and allocates a new receipt
// for each separately authorized release. The resource bytes stay out of the state file.
func RecordDataRelease(s *State, r Request, now time.Time, policy *DirectPolicy, fields []string, content []byte) (Result, DataReleaseRecord, error) {
	key, fingerprint, err := directReceiptIdentity(r)
	if err != nil {
		return Result{}, DataReleaseRecord{}, err
	}
	execution := policy.ref("/executions", recordHash(key))
	digest := recordHash(string(content))
	if old, ok := s.Receipts[key]; ok {
		if old.Digest != fingerprint {
			return Result{}, DataReleaseRecord{}, ErrRequestConflict
		}
		if old.Result.ExecutionDigest != digest {
			// The file adapter cannot reproduce the original result under current conditions.
			return Result{}, DataReleaseRecord{}, ErrDeliveryDenied
		}
		execution = old.Result.ExecutionRef
	}
	s.Sequence++
	id := recordHash(key + "|" + strconv.FormatUint(s.Sequence, 10))
	in := r.Parameters.DataAccess
	record := DataReleaseRecord{ExecutionRef: execution, ReceiptRef: policy.ref("/evidence", id), GrantRef: in.GrantRef,
		DataDOI: in.DataDOI, Recipient: in.Recipient, Fields: fields, Digest: digest, PreparedAt: timestamp(now)}
	if s.DataReleases == nil {
		s.DataReleases = make(map[string]DataReleaseRecord)
	}
	s.DataReleases[id] = record
	result := Result{RequestID: r.RequestID, Operation: r.Operation, ObjectID: id, Sequence: s.Sequence,
		CommittedAt: now.Unix(), ExecutionRef: execution, ExecutionDigest: digest}
	s.Receipts[key] = Receipt{Actor: r.Actor, Digest: fingerprint, Result: result}
	return result, record, nil
}
