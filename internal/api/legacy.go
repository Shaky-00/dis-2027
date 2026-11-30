package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

func problem(w http.ResponseWriter, e error) {
	status := 500
	code := "internal_error"
	retryable := false
	switch {
	case errors.Is(e, domain.ErrInvalid):
		status = 400
		code = "invalid_request"
	case errors.Is(e, domain.ErrUnauthorized):
		status = 403
		code = "unauthorized"
	case errors.Is(e, domain.ErrNotFound):
		status = 404
		code = "not_found"
	case errors.Is(e, domain.ErrLedgerConflict):
		status = 409
		code = "ledger_conflict"
		retryable = true
		w.Header().Set("Retry-After", "1")
	case errors.Is(e, domain.ErrConflict):
		status = 409
		code = "conflict"
	}
	message := "internal server error"
	if status != 500 {
		message = e.Error()
	}
	write(w, status, map[string]any{"error": message, "code": code, "retryable": retryable})
}
func (s *Server) submit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var req domain.Request
	if err := d.Decode(&req); err != nil {
		problem(w, domain.ErrInvalid)
		return
	}
	if err := d.Decode(new(any)); err != io.EOF {
		problem(w, domain.ErrInvalid)
		return
	}
	if domain.IsResourceMutation(req.Operation) || domain.IsDirectMutation(req.Operation) || req.Operation == domain.AccessData {
		problem(w, domain.ErrInvalid)
		return
	}
	result, err := s.Store.Submit(req)
	if err != nil {
		problem(w, err)
		return
	}
	write(w, 200, result)
}
func (s *Server) identity(w http.ResponseWriter, r *http.Request) {
	if reader, ok := s.Store.(interface {
		GetIdentity(string) (domain.Identity, error)
	}); ok {
		v, e := reader.GetIdentity(r.PathValue("id"))
		if e != nil {
			problem(w, e)
			return
		}
		write(w, 200, v)
		return
	}
	state, e := s.Store.View()
	if e != nil {
		problem(w, e)
		return
	}
	v, ok := state.Identities[r.PathValue("id")]
	if !ok {
		problem(w, domain.ErrNotFound)
		return
	}
	write(w, 200, v)
}
func (s *Server) data(w http.ResponseWriter, r *http.Request) {
	if reader, ok := s.Store.(interface {
		GetData(string) (domain.DataIdentifier, error)
	}); ok {
		v, e := reader.GetData(r.PathValue("id"))
		if e != nil {
			problem(w, e)
			return
		}
		if v.Resource != nil {
			problem(w, domain.ErrNotFound)
			return
		}
		write(w, 200, v)
		return
	}
	state, e := s.Store.View()
	if e != nil {
		problem(w, e)
		return
	}
	v, ok := state.Data[r.PathValue("id")]
	if !ok || v.Resource != nil {
		problem(w, domain.ErrNotFound)
		return
	}
	write(w, 200, v)
}
func (s *Server) authorization(w http.ResponseWriter, r *http.Request) {
	if reader, ok := s.Store.(interface {
		GetAuthorization(string, string) (domain.AuthorizationRecord, error)
	}); ok {
		q := r.URL.Query()
		v, e := reader.GetAuthorization(q.Get("data_id"), q.Get("recipient"))
		if e != nil {
			problem(w, e)
			return
		}
		write(w, 200, v)
		return
	}
	state, e := s.Store.View()
	if e != nil {
		problem(w, e)
		return
	}
	q := r.URL.Query()
	_, v, ok := domain.FindAuthorization(state, q.Get("data_id"), q.Get("recipient"))
	if !ok {
		problem(w, domain.ErrNotFound)
		return
	}
	write(w, 200, v)
}
