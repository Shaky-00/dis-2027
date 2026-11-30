package api

import (
	"context"
	"net/http"
	"strconv"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

type dataAccessBackend interface {
	DataAccessEnabled() bool
	ReleaseData(context.Context, domain.Request, func(domain.DataReleaseRecord, []byte)) error
}

func (s *Server) accessData(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	input := new(domain.DataAccessInput)
	req, requestID, err := readDirectRequest(w, r, domain.AccessData, domain.Parameters{DataAccess: input}, input,
		"Data_DOI", "Data_Action", "Executor_DOI", "Recipient_DOI", "Grant_Ref", "Scope", "Use_Context", "Params")
	if err == nil && s.access == nil {
		err = domain.ErrDirectUnavailable
	}
	if err == nil {
		err = s.access.ReleaseData(r.Context(), req, func(record domain.DataReleaseRecord, content []byte) {
			writeReleasedData(w, requestID, record, content)
		})
	}
	if err != nil {
		resourceProblem(w, "O13", requestID, err)
	}
}

func writeReleasedData(w http.ResponseWriter, requestID string, record domain.DataReleaseRecord, content []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(content)))
	h.Set(dipRequestIDHeader, requestID)
	h.Set("DIP-Execution", record.ExecutionRef)
	h.Set("DIP-Execution-State", "succeeded")
	h.Set("DIP-Receipt", record.ReceiptRef)
	h.Set("DIP-Delivery-State", "released")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
	_ = http.NewResponseController(w).Flush()
}
