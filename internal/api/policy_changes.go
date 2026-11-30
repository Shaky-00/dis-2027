package api

import (
	"net/http"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

func (s *Server) changePolicy(w http.ResponseWriter, r *http.Request) {
	input := new(domain.PolicyChangeInput)
	s.submitDirect(w, r, "O06", domain.ChangePolicy, domain.Parameters{PolicyChange: input}, input,
		"Data_DOI", "Management_Basis_Ref", "Effective_At", "Rule_Ref", "Rule")
}
