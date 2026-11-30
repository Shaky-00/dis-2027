package api

import (
	"net/http"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

type searchBackend interface {
	DiscoverResources(domain.Request) (domain.ResourceSearchResult, error)
	SearchRange() string
}

func (s *Server) searchResources(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	input := new(domain.ResourceSearchInput)
	req, requestID, err := readDIPRequest(w, r, domain.SearchResources, domain.Parameters{Search: input}, input,
		"Search_Range", "Data_Description", "Filters", "Related_Object", "Cursor")
	if err == nil && s.search == nil {
		err = domain.ErrDirectUnavailable
	}
	if err != nil {
		resourceProblem(w, "O05", requestID, err)
		return
	}
	found, err := s.search.DiscoverResources(req)
	if err != nil {
		resourceProblem(w, "O05", requestID, err)
		return
	}
	w.Header().Set(dipRequestIDHeader, requestID)
	write(w, http.StatusOK, struct {
		RequestID string `json:"Request_ID"`
		domain.ResourceSearchResult
	}{requestID, found})
}
