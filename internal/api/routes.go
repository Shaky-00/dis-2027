package api

import "net/http"

func (s *Server) routes(capabilities CapabilitiesConfig) http.Handler {
	mux := http.NewServeMux()
	s.registerServiceRoutes(mux, capabilities)
	s.registerIdentityRoutes(mux)
	s.registerResourceDirectoryRoutes(mux)
	s.registerAuthorizationRoutes(mux)
	s.registerResourceAccessRoutes(mux)
	s.registerLegacyRoutes(mux)
	return mux
}

func (s *Server) registerServiceRoutes(mux *http.ServeMux, capabilities CapabilitiesConfig) {
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /capabilities", capabilities.serve)
}

func (s *Server) registerIdentityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /subject-associations", s.associateSubject)
	mux.HandleFunc("GET /subject-associations/{id}", s.getSubjectAssociation)
}

func (s *Server) registerResourceDirectoryRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /resource-changes", s.resourceChange)
	mux.HandleFunc("GET /objects/{id}", s.resolveObject)
	mux.HandleFunc("POST /object-resolution", s.resolveObjectSource)
	mux.HandleFunc("POST /resource-search", s.searchResources)
}

func (s *Server) registerAuthorizationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /policy-changes", s.changePolicy)
	mux.HandleFunc("POST /authorization-requests", s.requestAuthorization)
	mux.HandleFunc("GET /authorization-requests/{id}", s.getAuthorizationRequest)
	mux.HandleFunc("POST /authorization-decisions", s.decideAuthorization)
	mux.HandleFunc("POST /delegations", s.delegateGrant)
	mux.HandleFunc("GET /grants/{id}", s.getGrant)
	mux.HandleFunc("POST /grant-state-changes", s.changeGrantState)
	mux.HandleFunc("GET /grant-state-changes/{id}", s.getGrantStateChange)
}

func (s *Server) registerResourceAccessRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /data-access", s.accessData)
}

func (s *Server) registerLegacyRoutes(mux *http.ServeMux) {
	// 这组接口服务于原有交易提交和查询，/v1 客户端可继续直接调用。
	for _, prefix := range []string{"/legacy", "/v1"} {
		mux.HandleFunc("POST "+prefix+"/transactions", s.submit)
		mux.HandleFunc("GET "+prefix+"/identities/{id}", s.identity)
		mux.HandleFunc("GET "+prefix+"/data/{id}", s.data)
		mux.HandleFunc("GET "+prefix+"/authorizations", s.authorization)
	}
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	write(w, http.StatusOK, map[string]string{"Status": "ok", "backend": s.Store.Name()})
}
