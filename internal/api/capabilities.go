package api

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/han-ry19/DIS-reconstruct/internal/backend"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

const (
	capabilitiesPath      = "/capabilities"
	capabilitiesOperation = "O01"
	capabilitiesRole      = "discovery"
)

// CapabilitiesConfig identifies the deployment and its externally reachable O01 URL.
type CapabilitiesConfig struct {
	ServiceDOI              string
	PublicURL               string
	resourceChangesEnabled  func() bool
	sourceResolutionEnabled func() bool
	directCapabilities      func() (base string, associations, authorization bool)
	dataAccessEnabled       func() bool
	searchRange             func() string
	policyChangesEnabled    func() bool
}

var dnsLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func NewBackendWithCapabilities(store backend.Backend, config CapabilitiesConfig) (http.Handler, error) {
	name := strings.TrimSuffix(config.ServiceDOI, ".")
	if len(name) > 253 || !strings.Contains(name, ".") {
		return nil, fmt.Errorf("service DOI must be a complete DNS name")
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(label) {
			return nil, fmt.Errorf("service DOI must be a complete DNS name")
		}
	}
	if config.PublicURL != "" {
		u, err := url.Parse(config.PublicURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path == "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(config.PublicURL, "#") {
			return nil, fmt.Errorf("capabilities URL must be an absolute HTTPS endpoint without credentials, query, or fragment")
		}
	}
	return newBackend(store, config), nil
}

type capabilityEndpoint struct {
	Method string `json:"Method"`
	URI    string `json:"Endpoint_URI"`
}

type capabilitiesResponse struct {
	RequestID    string                          `json:"Request_ID"`
	ServiceDOI   string                          `json:"Service_DOI"`
	Roles        []string                        `json:"Roles"`
	Operations   []string                        `json:"Operations"`
	AuthMethods  []string                        `json:"Auth_Methods"`
	Endpoints    map[string][]capabilityEndpoint `json:"Endpoints"`
	SearchRanges []string                        `json:"Search_Ranges,omitempty"`
}

func (c CapabilitiesConfig) serve(w http.ResponseWriter, r *http.Request) {
	// Responses carry a per-request correlation ID.
	w.Header().Set("Cache-Control", "no-store")
	requestID, ok := dipGETRequestID(r)
	if !ok {
		writeDIPInvalidRequest(w, capabilitiesOperation, diagnosticRequestID(), "A single non-empty DIP-Request-ID header is required.")
		return
	}

	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query["Role"]) > 1 || len(query["Operation_ID"]) > 1 || len(query["Extension_ID"]) > 1 {
		writeDIPInvalidRequest(w, capabilitiesOperation, requestID, "Use at most one value per capability filter.")
		return
	}
	operation := query.Get("Operation_ID")
	if query.Has("Operation_ID") && !validDIPOperation(operation) {
		writeDIPInvalidRequest(w, capabilitiesOperation, requestID, "Operation_ID must be one of O01 through O20.")
		return
	}

	response := capabilitiesResponse{
		RequestID: requestID, ServiceDOI: c.ServiceDOI,
		Roles: []string{}, Operations: []string{}, AuthMethods: []string{},
		Endpoints: map[string][]capabilityEndpoint{},
	}
	matches := func(role, op string) bool {
		return !query.Has("Extension_ID") && (!query.Has("Role") || query.Get("Role") == role) && (!query.Has("Operation_ID") || operation == op)
	}
	if matches(capabilitiesRole, capabilitiesOperation) {
		response.Roles = append(response.Roles, capabilitiesRole)
		response.Operations = append(response.Operations, capabilitiesOperation)
		response.Endpoints[capabilitiesOperation] = []capabilityEndpoint{{Method: http.MethodGet, URI: c.endpoint(r)}}
	}
	if matches("registry", "O03") && c.resourceChangesEnabled != nil && c.resourceChangesEnabled() {
		base, err := url.Parse(c.endpoint(r))
		if err == nil {
			response.Roles = append(response.Roles, "registry")
			response.Operations = append(response.Operations, "O03")
			response.AuthMethods = append(response.AuthMethods, "DIS-Signature")
			endpoint := base.ResolveReference(&url.URL{Path: "resource-changes"}).String()
			response.Endpoints["O03"] = []capabilityEndpoint{{Method: http.MethodPost, URI: endpoint}}
		}
	}
	if matches("directory", "O04") && c.sourceResolutionEnabled != nil && c.sourceResolutionEnabled() {
		base, err := url.Parse(c.endpoint(r))
		if err == nil {
			response.Roles = append(response.Roles, "directory")
			response.Operations = append(response.Operations, "O04")
			if len(response.AuthMethods) == 0 {
				response.AuthMethods = append(response.AuthMethods, "DIS-Signature")
			}
			objectPath := base.ResolveReference(&url.URL{Path: "objects/"}).String()
			response.Endpoints["O04"] = []capabilityEndpoint{
				{Method: http.MethodGet, URI: objectPath + "{id}"},
				{Method: http.MethodPost, URI: base.ResolveReference(&url.URL{Path: "object-resolution"}).String()},
			}
		}
	}
	if matches("directory", "O05") && c.searchRange != nil {
		base, err := url.Parse(c.endpoint(r))
		if scope := c.searchRange(); scope != "" && err == nil {
			if !slices.Contains(response.Roles, "directory") {
				response.Roles = append(response.Roles, "directory")
			}
			response.Operations = append(response.Operations, "O05")
			response.SearchRanges = []string{scope}
			response.Endpoints["O05"] = []capabilityEndpoint{{Method: http.MethodPost, URI: base.ResolveReference(&url.URL{Path: "resource-search"}).String()}}
			if len(response.AuthMethods) == 0 {
				response.AuthMethods = append(response.AuthMethods, "DIS-Signature")
			}
		}
	}
	if c.directCapabilities != nil {
		base, associations, authorization := c.directCapabilities()
		addSigned := func(role, operation string, endpoints ...capabilityEndpoint) {
			if !matches(role, operation) {
				return
			}
			if !slices.Contains(response.Roles, role) {
				response.Roles = append(response.Roles, role)
			}
			response.Operations = append(response.Operations, operation)
			for i := range endpoints {
				endpoints[i].URI = base + endpoints[i].URI
			}
			response.Endpoints[operation] = endpoints
			if len(response.AuthMethods) == 0 {
				response.AuthMethods = append(response.AuthMethods, "DIS-Signature")
			}
		}
		if associations {
			addSigned("identity", "O02", capabilityEndpoint{http.MethodPost, domain.SubjectAssociationsPath})
		}
		if authorization {
			addSigned("authorization", "O07", capabilityEndpoint{http.MethodPost, domain.ApplicationsPath})
			addSigned("authorization", "O08", capabilityEndpoint{http.MethodPost, domain.DecisionsPath})
			addSigned("authorization", "O09",
				capabilityEndpoint{http.MethodGet, domain.ApplicationsPath + "/{id}"},
				capabilityEndpoint{http.MethodGet, domain.GrantsPath + "/{id}"},
				capabilityEndpoint{http.MethodGet, domain.GrantChangesPath + "/{id}"})
			addSigned("authorization", "O12", capabilityEndpoint{http.MethodPost, domain.GrantChangesPath})
			addSigned("authorization", "O11", capabilityEndpoint{http.MethodPost, domain.DelegationsPath})
			if c.policyChangesEnabled != nil && c.policyChangesEnabled() {
				addSigned("authorization", "O06", capabilityEndpoint{http.MethodPost, "/policy-changes"})
			}
		}
		if c.dataAccessEnabled != nil && c.dataAccessEnabled() {
			addSigned("resource", "O13", capabilityEndpoint{http.MethodPost, "/data-access"})
		}
		slices.Sort(response.Operations)
	}
	w.Header().Set(dipRequestIDHeader, requestID)
	write(w, http.StatusOK, response)
}

func validDIPOperation(operation string) bool {
	if len(operation) != 3 || operation[0] != 'O' || operation[1] < '0' || operation[1] > '9' || operation[2] < '0' || operation[2] > '9' {
		return false
	}
	return operation >= "O01" && operation <= "O20"
}

func (c CapabilitiesConfig) endpoint(r *http.Request) string {
	if c.PublicURL != "" {
		return c.PublicURL
	}
	// Direct listeners advertise their own address. Proxy deployments set PublicURL.
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return (&url.URL{Scheme: scheme, Host: r.Host, Path: capabilitiesPath}).String()
}
