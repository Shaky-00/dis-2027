package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

type directBackend interface {
	LookupDirect(domain.Request) (domain.DirectResult, error)
	DirectCapabilities() (base string, associations, authorization bool)
}

func (s *Server) associateSubject(w http.ResponseWriter, r *http.Request) {
	input := new(domain.SubjectAssociationInput)
	s.submitDirect(w, r, "O02", domain.AssociateSubject, domain.Parameters{SubjectAssociation: input}, input,
		"Source_System", "ID_Scheme", "Native_ID", "Identity_Proof", "Subject_DOI")
}

func (s *Server) requestAuthorization(w http.ResponseWriter, r *http.Request) {
	input := new(domain.ApplicationInput)
	s.submitDirect(w, r, "O07", domain.RequestAuthorization, domain.Parameters{Application: input}, input,
		"Data_DOI", "DU_DOI", "Executor_DOI", "Recipient_DOI", "Scope", "Use_Context", "Valid_Until", "Delegable_Scope", "Evidence_Refs")
}

func (s *Server) decideAuthorization(w http.ResponseWriter, r *http.Request) {
	input := new(domain.DecisionInput)
	s.submitDirect(w, r, "O08", domain.DecideAuthorization, domain.Parameters{Decision: input}, input,
		"Decision", "Decision_Basis_Ref", "Application_Ref", "Grant_Spec", "Reason")
}

func (s *Server) changeGrantState(w http.ResponseWriter, r *http.Request) {
	input := new(domain.GrantChangeInput)
	s.submitDirect(w, r, "O12", domain.ChangeGrant, domain.Parameters{GrantChange: input}, input,
		"Grant_Ref", "Change_Action", "Decision_Basis_Ref", "Effective_At", "Scope", "Delegable_Scope")
}

func (s *Server) submitDirect(w http.ResponseWriter, r *http.Request, operation, signedOperation string, parameters domain.Parameters, input any, allowed ...string) {
	w.Header().Set("Cache-Control", "no-store")
	req, requestID, err := readDirectRequest(w, r, signedOperation, parameters, input, allowed...)
	if err != nil {
		resourceProblem(w, operation, requestID, err)
		return
	}
	if s.direct == nil {
		resourceProblem(w, operation, requestID, domain.ErrDirectUnavailable)
		return
	}
	var result domain.Result
	if contextual, ok := s.Store.(interface {
		SubmitContext(context.Context, domain.Request) (domain.Result, error)
	}); ok {
		result, err = contextual.SubmitContext(r.Context(), req)
	} else {
		result, err = s.Store.Submit(req)
	}
	if err != nil {
		resourceProblem(w, operation, requestID, err)
		return
	}
	if result.Direct == nil {
		resourceProblem(w, operation, requestID, domain.ErrDirectUnavailable)
		return
	}
	out := *result.Direct
	status := http.StatusOK
	switch {
	case out.Created && out.Association != nil:
		status = http.StatusCreated
		w.Header().Set("Location", out.Association.Ref)
	case operation == "O07":
		status = http.StatusAccepted
		w.Header().Set("Location", out.ApplicationRef)
	case out.ChangeRef != "":
		status = http.StatusCreated
		w.Header().Set("Location", out.ChangeRef)
	case out.PolicyRef != "":
		status = http.StatusCreated
		w.Header().Set("Location", out.PolicyRef)
	case out.GrantRef != "":
		status = http.StatusCreated
		w.Header().Set("Location", out.GrantRef)
	}
	writeDirect(w, status, requestID, out)
}

func readDirectRequest(w http.ResponseWriter, r *http.Request, signedOperation string, parameters domain.Parameters, input any, allowed ...string) (domain.Request, string, error) {
	req, requestID, err := readDIPRequest(w, r, signedOperation, parameters, input, allowed...)
	if err == nil && req.Actor == "" {
		err = domain.ErrAuthentication
	}
	return req, requestID, err
}

func readDIPRequest(w http.ResponseWriter, r *http.Request, signedOperation string, parameters domain.Parameters, input any, allowed ...string) (domain.Request, string, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	defer r.Body.Close()
	fields, requestID, err := readDIPFields(r.Body, append(allowed, "Request_ID", "On_Behalf_Of_DOI", "Representation_Ref")...)
	if !domain.ValidDIPRequestID(requestID) {
		return domain.Request{}, diagnosticRequestID(), domain.ErrInvalid
	}
	if err != nil {
		return domain.Request{}, requestID, domain.ErrInvalid
	}
	if fields["On_Behalf_Of_DOI"] != nil || fields["Representation_Ref"] != nil {
		return domain.Request{}, requestID, domain.ErrUnsupportedConstraint
	}
	delete(fields, "Request_ID")
	if checkDirectFields(fields) != nil || decodeDIPFields(fields, input) != nil {
		return domain.Request{}, requestID, domain.ErrInvalid
	}
	req, err := resourceCredentials(r)
	if err != nil {
		return domain.Request{}, requestID, domain.ErrAuthentication
	}
	req.RequestID, req.Operation, req.Parameters = requestID, signedOperation, parameters
	return req, requestID, nil
}

var directNestedFields = map[string][]string{
	"Identity_Proof": {"Proof_Format", "Proof_Value", "Proof_Ref"},
	"Grant_Spec": {"Data_DOI", "DU_DOI", "Scope", "Executor_DOI", "Recipient_DOI", "Use_Context",
		"Valid_From", "Valid_Until", "Delegable_Scope", "Terms_Ref"},
	"Scope":           {"Actions", "Fields", "Executors", "Recipients"},
	"Delegable_Scope": {"Actions", "Fields", "Executors", "Recipients"},
	"Use_Context":     {"Use_Purpose", "Task_ID"},
	"Related_Object":  {"Data_DOI", "Relation_Type"},
	"Rule":            {"Rule_Format", "Rule_Value"},
}

// Keep omitted constraints distinct from explicitly empty ones on signed requests.
func checkDirectFields(fields map[string]json.RawMessage) error {
	for name, raw := range fields {
		raw = bytes.TrimSpace(raw)
		if bytes.Equal(raw, []byte("null")) {
			return domain.ErrInvalid
		}
		switch name {
		case "Application_Ref", "Subject_DOI", "Valid_From", "Valid_Until",
			"Terms_Ref", "Proof_Format", "Proof_Value", "Proof_Ref", "Executor_DOI", "Recipient_DOI", "Effective_At":
			if bytes.Equal(raw, []byte(`""`)) {
				return domain.ErrInvalid
			}
		}
		if allowed, ok := directNestedFields[name]; ok {
			nested, _, err := readDIPFields(bytes.NewReader(raw), allowed...)
			if err != nil || checkDirectFields(nested) != nil {
				return domain.ErrInvalid
			}
		}
	}
	return nil
}

func (s *Server) getSubjectAssociation(w http.ResponseWriter, r *http.Request) {
	s.lookupDirect(w, r, "O02", domain.ReadAssociation)
}

func (s *Server) getAuthorizationRequest(w http.ResponseWriter, r *http.Request) {
	s.lookupDirect(w, r, "O09", domain.ReadApplication)
}

func (s *Server) getGrant(w http.ResponseWriter, r *http.Request) {
	s.lookupDirect(w, r, "O09", domain.ReadGrant)
}

func (s *Server) getGrantStateChange(w http.ResponseWriter, r *http.Request) {
	s.lookupDirect(w, r, "O09", domain.ReadGrantChange)
}

func (s *Server) lookupDirect(w http.ResponseWriter, r *http.Request, operation, signedOperation string) {
	w.Header().Set("Cache-Control", "no-store")
	requestID, ok := dipGETRequestID(r)
	if !ok || !domain.ValidDIPRequestID(requestID) {
		resourceProblem(w, operation, diagnosticRequestID(), domain.ErrInvalid)
		return
	}
	if r.Header.Get("DIP-On-Behalf-Of") != "" || r.Header.Get("DIP-Representation") != "" {
		resourceProblem(w, operation, requestID, domain.ErrUnsupportedConstraint)
		return
	}
	req, err := resourceCredentials(r)
	if err != nil || req.Actor == "" {
		resourceProblem(w, operation, requestID, domain.ErrAuthentication)
		return
	}
	if s.direct == nil {
		resourceProblem(w, operation, requestID, domain.ErrDirectUnavailable)
		return
	}
	req.RequestID, req.Operation, req.Parameters.RecordID = requestID, signedOperation, r.PathValue("id")
	out, err := s.direct.LookupDirect(req)
	if err != nil {
		resourceProblem(w, operation, requestID, err)
		return
	}
	writeDirect(w, http.StatusOK, requestID, out)
}

func writeDirect(w http.ResponseWriter, status int, requestID string, out domain.DirectResult) {
	w.Header().Set(dipRequestIDHeader, requestID)
	if out.Association != nil {
		write(w, status, struct {
			RequestID string `json:"Request_ID"`
			domain.SubjectAssociation
		}{requestID, *out.Association})
		return
	}
	out.Created = false
	write(w, status, struct {
		RequestID string `json:"Request_ID"`
		domain.DirectResult
	}{requestID, out})
}
