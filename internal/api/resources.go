package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

type resourceChangeRequest struct {
	RequestID         string `json:"Request_ID"`
	Action            string `json:"Resource_Action"`
	DataDOI           string `json:"Data_DOI,omitempty"`
	OnBehalf          string `json:"On_Behalf_Of_DOI,omitempty"`
	RepresentationRef string `json:"Representation_Ref,omitempty"`
	CustodyReceiptRef string `json:"Custody_Receipt_Ref,omitempty"`
	domain.ResourceChange
}

type resourceChangeResponse struct {
	RequestID string `json:"Request_ID"`
	domain.ResourceVersion
}

type resourceResolution struct {
	RequestID string `json:"Request_ID"`
	domain.ResourceResolution
}

func (s *Server) resourceChange(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	defer r.Body.Close()
	input, err := decodeResourceChange(r.Body)
	requestID := input.RequestID
	if !domain.ValidDIPRequestID(requestID) {
		writeDIPInvalidRequest(w, "O03", diagnosticRequestID(), "A valid JSON Request_ID is required.")
		return
	}
	if err != nil {
		writeDIPInvalidRequest(w, "O03", requestID, "Invalid O03 JSON fields.")
		return
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		writeDIPInvalidRequest(w, "O03", requestID, "The request body must be application/json.")
		return
	}
	var operation string
	switch input.Action {
	case "register":
		operation = domain.ResourceRegister
	case "update":
		operation = domain.ResourceUpdate
	case "publish":
		operation = domain.ResourcePublish
	case "withdraw":
		operation = domain.ResourceWithdraw
	default:
		writeDIPInvalidRequest(w, "O03", requestID, "Unknown Resource_Action.")
		return
	}
	if (input.OnBehalf == "") != (input.RepresentationRef == "") {
		writeDIPInvalidRequest(w, "O03", requestID, "Both representation fields are required together.")
		return
	}
	if input.OnBehalf != "" {
		resourceProblem(w, "O03", requestID, domain.ErrScopeDenied)
		return
	}
	if input.CustodyReceiptRef != "" {
		resourceProblem(w, "O03", requestID, domain.ErrUnsupportedConstraint)
		return
	}
	request, err := resourceCredentials(r)
	if err != nil || request.Actor == "" {
		resourceProblem(w, "O03", requestID, domain.ErrAuthentication)
		return
	}
	request.Operation, request.RequestID = operation, requestID
	request.Parameters = domain.Parameters{DataID: domain.NormalizeResourceDOI(input.DataDOI), Resource: &input.ResourceChange}
	if input.DataDOI != "" && !domain.ValidResourceDOI(request.Parameters.DataID) {
		resourceProblem(w, "O03", requestID, domain.ErrInvalid)
		return
	}
	result, err := s.Store.Submit(request)
	if errors.Is(err, domain.ErrLedgerConflict) && r.Context().Err() == nil {
		// The same signed business request can be re-evaluated on a newer snapshot.
		result, err = s.Store.Submit(request)
	}
	if err != nil || result.Resource == nil {
		resourceProblem(w, "O03", requestID, err)
		return
	}
	w.Header().Set(dipRequestIDHeader, requestID)
	status := http.StatusOK
	if operation == domain.ResourceRegister {
		status = http.StatusCreated
		w.Header().Set("Location", "/objects/"+result.Resource.DataDOI)
	}
	write(w, status, resourceChangeResponse{requestID, *result.Resource})
}

func (s *Server) resolveObject(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	requestID, ok := dipGETRequestID(r)
	if !ok || !domain.ValidDIPRequestID(requestID) {
		writeDIPInvalidRequest(w, "O04", diagnosticRequestID(), "A valid DIP-Request-ID is required.")
		return
	}
	id := domain.NormalizeResourceDOI(r.PathValue("id"))
	if !domain.ValidResourceDOI(id) {
		resourceProblem(w, "O04", requestID, domain.ErrInvalid)
		return
	}
	onBehalf := r.Header.Get("DIP-On-Behalf-Of")
	representation := r.Header.Get("DIP-Representation")
	if (onBehalf == "") != (representation == "") {
		writeDIPInvalidRequest(w, "O04", requestID, "Both representation headers are required together.")
		return
	}
	if onBehalf != "" {
		resourceProblem(w, "O04", requestID, domain.ErrScopeDenied)
		return
	}
	request, err := resourceCredentials(r)
	if err != nil {
		resourceProblem(w, "O04", requestID, err)
		return
	}
	request.Operation, request.RequestID, request.Parameters.DataID = domain.ResourceResolve, requestID, id
	reader, ok := s.Store.(interface {
		ResolveResource(domain.Request) (domain.ResourceResolution, error)
	})
	if !ok {
		resourceProblem(w, "O04", requestID, nil)
		return
	}
	data, err := reader.ResolveResource(request)
	if err != nil || data.DataDOI == "" || data.Descriptor == nil {
		resourceProblem(w, "O04", requestID, err)
		return
	}
	w.Header().Set(dipRequestIDHeader, requestID)
	write(w, http.StatusOK, resourceResolution{requestID, data})
}

func (s *Server) resolveObjectSource(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	defer r.Body.Close()
	fields, requestID, err := readDIPFields(r.Body, "Request_ID", "Source_System", "ID_Scheme", "Native_ID", "On_Behalf_Of_DOI", "Representation_Ref")
	if !domain.ValidDIPRequestID(requestID) {
		writeDIPInvalidRequest(w, "O04", diagnosticRequestID(), "A valid JSON Request_ID is required.")
		return
	}
	var input struct {
		domain.SourceKey
		RequestID         string `json:"Request_ID"`
		OnBehalf          string `json:"On_Behalf_Of_DOI"`
		RepresentationRef string `json:"Representation_Ref"`
	}
	mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaErr != nil || mediaType != "application/json" || decodeDIPFields(fields, &input) != nil {
		writeDIPInvalidRequest(w, "O04", requestID, "A JSON source identifier is required.")
		return
	}
	if (input.OnBehalf == "") != (input.RepresentationRef == "") {
		writeDIPInvalidRequest(w, "O04", requestID, "Both representation fields are required together.")
		return
	}
	if input.OnBehalf != "" {
		resourceProblem(w, "O04", requestID, domain.ErrScopeDenied)
		return
	}
	request, err := resourceCredentials(r)
	if err != nil {
		resourceProblem(w, "O04", requestID, err)
		return
	}
	request.Operation, request.RequestID, request.Parameters.Source = domain.ResourceResolveSource, requestID, &input.SourceKey
	reader, ok := s.Store.(interface {
		ResolveSource(domain.Request) (domain.SourceResolution, error)
	})
	if !ok {
		resourceProblem(w, "O04", requestID, nil)
		return
	}
	result, err := reader.ResolveSource(request)
	if err != nil || (result.ResourceResolution == nil && len(result.Candidates) == 0) {
		resourceProblem(w, "O04", requestID, err)
		return
	}
	w.Header().Set(dipRequestIDHeader, requestID)
	write(w, http.StatusOK, struct {
		RequestID string `json:"Request_ID"`
		domain.SourceResolution
	}{requestID, result})
}

// Credentials use a local profile of the existing DIS-request-v1 Ed25519 format.
func resourceCredentials(r *http.Request) (domain.Request, error) {
	var values [4]string
	var present int
	for i, header := range []string{"DIS-Domain", "DIS-Actor", "DIS-Timestamp", "DIS-Signature"} {
		v := r.Header.Values(header)
		if len(v) == 0 {
			continue
		}
		if len(v) != 1 || strings.TrimSpace(v[0]) == "" || len(v[0]) > 256 {
			return domain.Request{}, domain.ErrAuthentication
		}
		values[i] = v[0]
		present++
	}
	if present == 0 {
		return domain.Request{}, nil
	}
	timestamp, err := strconv.ParseInt(values[2], 10, 64)
	if present != len(values) || err != nil || timestamp <= 0 {
		return domain.Request{}, domain.ErrAuthentication
	}
	return domain.Request{Domain: values[0], Actor: values[1], Timestamp: timestamp, Signature: values[3]}, nil
}

func resourceProblem(w http.ResponseWriter, operation, requestID string, err error) {
	status, code, detail := http.StatusServiceUnavailable, "status_unavailable", "Required service state is unavailable."
	switch {
	case errors.Is(err, domain.ErrInvalid):
		status, code, detail = 400, "invalid_request", "Required fields are missing or invalid."
	case errors.Is(err, domain.ErrUnsupportedConstraint):
		status, code, detail = 400, "unsupported_constraint", "This service does not support the requested variant or constraint."
	case errors.Is(err, domain.ErrAuthentication):
		status, code, detail = 401, "authentication_required", "A valid DIS request signature is required."
		w.Header().Set("WWW-Authenticate", `DIS-Signature realm="DIS"`)
	case errors.Is(err, domain.ErrScopeDenied), errors.Is(err, domain.ErrUnauthorized):
		status, code, detail = 403, "scope_denied", "The caller cannot perform this operation."
	case errors.Is(err, domain.ErrGrantRevoked):
		status, code, detail = 403, "grant_revoked", "The grant has been revoked."
	case errors.Is(err, domain.ErrDeliveryDenied):
		status, code, detail = 403, "delivery_denied", "The service cannot safely deliver the requested content."
	case errors.Is(err, domain.ErrHTTPSourceUnavailable):
		status, code, detail = 503, "status_unavailable", "The configured HTTP source is unavailable."
	case errors.Is(err, domain.ErrPolicyUnavailable):
		status, code, detail = 503, "status_unavailable", "The current authorization rule could not be confirmed."
	case errors.Is(err, domain.ErrNotFound):
		status, code, detail = 404, "not_available", "No record is available for this request."
	case errors.Is(err, domain.ErrRevisionConflict):
		status, code, detail = 409, "revision_conflict", "The expected revision does not match the current revision."
	case errors.Is(err, domain.ErrRequestConflict):
		status, code, detail = 409, "request_conflict", "The request conflicts with an existing record or request receipt."
	case errors.Is(err, domain.ErrLedgerConflict):
		w.Header().Set("Retry-After", "1")
	}
	writeDIPProblem(w, status, code, operation, requestID, detail)
}

// Read field names exactly and reject duplicates before decoding the typed input.
func decodeResourceChange(r io.Reader) (resourceChangeRequest, error) {
	fields, requestID, err := readDIPFields(r, "Request_ID", "Resource_Action", "Data_DOI", "On_Behalf_Of_DOI", "Representation_Ref", "Custody_Receipt_Ref",
		"Control_Basis_Ref", "Source_System", "Descriptor", "Changes", "Expected_Revision", "Visibility")
	input := resourceChangeRequest{RequestID: requestID}
	if err != nil {
		return input, err
	}
	if value, ok := fields["Visibility"]; ok && bytes.Equal(value, []byte("null")) {
		return input, domain.ErrInvalid
	}
	if value, ok := fields["Changes"]; ok {
		var changes map[string]json.RawMessage
		if json.Unmarshal(value, &changes) != nil || changes == nil {
			return input, domain.ErrInvalid
		}
		for name := range changes {
			if name != "Descriptor" && name != "Visibility" {
				return input, domain.ErrInvalid
			}
		}
		if value, ok := changes["Visibility"]; ok && bytes.Equal(value, []byte("null")) {
			return input, domain.ErrInvalid
		}
	}
	err = decodeDIPFields(fields, &input)
	return input, err
}

func readDIPFields(r io.Reader, allowed ...string) (map[string]json.RawMessage, string, error) {
	d := json.NewDecoder(r)
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, "", domain.ErrInvalid
	}
	fields := map[string]json.RawMessage{}
	var requestID string
	var invalid, ambiguousID bool
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return nil, requestID, domain.ErrInvalid
		}
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil {
			if name == "Request_ID" {
				requestID = ""
			}
			return nil, requestID, domain.ErrInvalid
		}
		if _, exists := fields[name]; exists {
			invalid = true
			ambiguousID = ambiguousID || name == "Request_ID"
		}
		fields[name] = raw
		if name == "Request_ID" {
			requestID = ""
			if !ambiguousID {
				_ = json.Unmarshal(raw, &requestID)
			}
		}
		if !slices.Contains(allowed, name) {
			invalid = true
		}
	}
	if _, err := d.Token(); err != nil || d.Decode(new(any)) != io.EOF || invalid {
		return nil, requestID, domain.ErrInvalid
	}
	return fields, requestID, nil
}

func decodeDIPFields(fields map[string]json.RawMessage, dst any) error {
	decoded, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(decoded))
	d.DisallowUnknownFields()
	return d.Decode(dst)
}
