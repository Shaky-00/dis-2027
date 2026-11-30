package api

import (
	"net/http"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

func (s *Server) delegateGrant(w http.ResponseWriter, r *http.Request) {
	input := new(domain.DelegationInput)
	s.submitDirect(w, r, "O11", domain.DelegateGrant, domain.Parameters{Delegation: input}, input,
		"Parent_Grant_Ref", "DU_DOI", "Scope", "Decision_Basis_Ref", "Executor_DOI", "Recipient_DOI",
		"Use_Context", "Valid_Until", "Terms_Ref", "Delegable_Scope")
}
