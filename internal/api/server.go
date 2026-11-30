package api

import (
	"net/http"

	"github.com/han-ry19/DIS-reconstruct/internal/backend"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

type Server struct {
	Store  backend.Backend
	direct directBackend
	access dataAccessBackend
}

func New(store domain.Store) http.Handler {
	return NewBackend(backend.Development{Store: store})
}
func NewBackend(store backend.Backend) http.Handler {
	return newBackend(store, CapabilitiesConfig{ServiceDOI: "dis.localhost"})
}
func newBackend(store backend.Backend, capabilities CapabilitiesConfig) http.Handler {
	s := &Server{Store: store}
	if support, ok := store.(interface{ ResourceChangesEnabled() bool }); ok {
		capabilities.resourceChangesEnabled = support.ResourceChangesEnabled
	}
	if reader, ok := store.(interface {
		ResolveResource(domain.Request) (domain.ResourceResolution, error)
		ResolveSource(domain.Request) (domain.SourceResolution, error)
		SourceResolutionEnabled() bool
	}); ok {
		capabilities.sourceResolutionEnabled = reader.SourceResolutionEnabled
	}
	if direct, ok := store.(directBackend); ok {
		s.direct = direct
		capabilities.directCapabilities = direct.DirectCapabilities
	}
	if access, ok := store.(dataAccessBackend); ok {
		s.access = access
		capabilities.dataAccessEnabled = access.DataAccessEnabled
	}
	return s.routes(capabilities)
}
