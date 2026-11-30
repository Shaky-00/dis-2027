package api_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/han-ry19/DIS-reconstruct/internal/api"
	"github.com/han-ry19/DIS-reconstruct/internal/backend"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

func TestCapabilitiesHTTP(t *testing.T) {
	server := httptest.NewServer(api.NewBackend(backend.Development{}))
	t.Cleanup(server.Close)

	for _, tc := range []struct {
		name, query, requestID string
		matches                bool
	}{
		{"unfiltered", "", "cap-01", true},
		{"implemented operation", "?Operation_ID=O01", "cap-02", true},
		{"unimplemented operation", "?Operation_ID=O02", "cap-03", false},
		{"last valid operation", "?Operation_ID=O20", "cap-04", false},
		{"matching role and operation", "?Role=discovery&Operation_ID=O01", "cap-05", true},
		{"unsupported role", "?Role=authorization&Operation_ID=O01", "cap-06", false},
		{"unsupported extension", "?Extension_ID=delegation&Operation_ID=O01", "cap-07", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, headers, body := capabilityGET(t, server, tc.query, tc.requestID)
			if status != http.StatusOK || headers.Get("Content-Type") != "application/json" || headers.Get("DIP-Request-ID") != tc.requestID {
				t.Fatalf("status=%d headers=%v body=%s", status, headers, body)
			}
			want := fmt.Sprintf(`{"Request_ID":%q,"Service_DOI":"dis.localhost","Roles":[],"Operations":[],"Auth_Methods":[],"Endpoints":{}}`, tc.requestID)
			if tc.matches {
				want = fmt.Sprintf(`{"Request_ID":%q,"Service_DOI":"dis.localhost","Roles":["discovery"],"Operations":["O01"],"Auth_Methods":[],"Endpoints":{"O01":[{"Method":"GET","Endpoint_URI":%q}]}}`, tc.requestID, server.URL+"/capabilities")
			}
			assertJSON(t, body, want)
			t.Logf("GET /capabilities%s DIP-Request-ID=%s → %d %s DIP-Request-ID=%s %s", tc.query, tc.requestID, status, headers.Get("Content-Type"), headers.Get("DIP-Request-ID"), body)
		})
	}

	for _, tc := range []struct {
		name, query string
		headers     []string
		correlated  bool
	}{
		{"illegal operation", "?Operation_ID=O21", []string{"cap-bad-op"}, true},
		{"lowercase operation", "?Operation_ID=o01", []string{"cap-case"}, true},
		{"empty operation", "?Operation_ID=", []string{"cap-empty-op"}, true},
		{"duplicate operation", "?Operation_ID=O01&Operation_ID=O02", []string{"cap-many-op"}, true},
		{"missing header", "", nil, false},
		{"query is not a request ID", "?Request_ID=query-only", nil, false},
		{"blank header", "", []string{" "}, false},
		{"duplicate header", "", []string{"one", "two"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, headers, body := capabilityGET(t, server, tc.query, tc.headers...)
			if status != http.StatusBadRequest || headers.Get("Content-Type") != "application/problem+json" {
				t.Fatalf("status=%d headers=%v body=%s", status, headers, body)
			}
			var problem struct {
				Status      int    `json:"status"`
				ErrorCode   string `json:"Error_Code"`
				OperationID string `json:"Operation_ID"`
				RequestID   string `json:"Request_ID"`
				Detail      string `json:"detail"`
			}
			if err := json.Unmarshal(body, &problem); err != nil {
				t.Fatal(err)
			}
			if problem.Status != status || problem.ErrorCode != "invalid_request" || problem.OperationID != "O01" || problem.Detail == "" {
				t.Fatalf("incorrect problem details: %s", body)
			}
			if problem.RequestID == "" || headers.Get("DIP-Request-ID") != problem.RequestID {
				t.Fatalf("incorrect request correlation: headers=%v body=%s", headers, body)
			}
			if tc.correlated && problem.RequestID != tc.headers[0] {
				t.Fatalf("valid request ID was replaced: %s", body)
			}
			if !tc.correlated && !strings.HasPrefix(problem.RequestID, "diagnostic-") {
				t.Fatalf("missing service-allocated diagnostic ID: %s", body)
			}
			t.Logf("GET /capabilities%s DIP-Request-ID=%v → %d %s DIP-Request-ID=%s %s", tc.query, tc.headers, status, headers.Get("Content-Type"), problem.RequestID, body)
		})
	}
}

func TestCapabilitiesConfiguredEndpoint(t *testing.T) {
	// Capability discovery is independent of the data backend.
	handler, err := api.NewBackendWithCapabilities(backend.Development{}, api.CapabilitiesConfig{
		ServiceDOI: "dis.lab.example", PublicURL: "https://dis.lab.example/dip/capabilities",
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	status, headers, body := capabilityGET(t, server, "?Operation_ID=O01", "public-url")
	if status != 200 || headers.Get("DIP-Request-ID") != "public-url" {
		t.Fatalf("status=%d headers=%v body=%s", status, headers, body)
	}
	assertJSON(t, body, `{"Request_ID":"public-url","Service_DOI":"dis.lab.example","Roles":["discovery"],"Operations":["O01"],"Auth_Methods":[],"Endpoints":{"O01":[{"Method":"GET","Endpoint_URI":"https://dis.lab.example/dip/capabilities"}]}}`)
}

func TestRegistryCapabilityUsesConfiguredRouteAndFilters(t *testing.T) {
	store := backend.Development{Store: emptyTestStore{}, ResourcePolicy: &domain.ResourcePolicy{Bindings: map[string]domain.ControlBinding{"configured": {}}}}
	handler, err := api.NewBackendWithCapabilities(store, api.CapabilitiesConfig{
		ServiceDOI: "dis.lab.example", PublicURL: "https://dis.lab.example/dip/capabilities",
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	status, _, body := capabilityGET(t, server, "?Role=registry&Operation_ID=O03", "registry-only")
	if status != 200 {
		t.Fatalf("status=%d body=%s", status, body)
	}
	assertJSON(t, body, `{"Request_ID":"registry-only","Service_DOI":"dis.lab.example","Roles":["registry"],"Operations":["O03"],"Auth_Methods":["DIS-Signature"],"Endpoints":{"O03":[{"Method":"POST","Endpoint_URI":"https://dis.lab.example/dip/resource-changes"}]}}`)
	status, _, body = capabilityGET(t, server, "?Operation_ID=O04", "missing-source-lookup")
	if status != 200 {
		t.Fatalf("status=%d body=%s", status, body)
	}
	assertJSON(t, body, `{"Request_ID":"missing-source-lookup","Service_DOI":"dis.lab.example","Roles":[],"Operations":[],"Auth_Methods":[],"Endpoints":{}}`)
}

func TestExistingHTTPRoutesWithCapabilities(t *testing.T) {
	server := httptest.NewServer(api.New(emptyTestStore{}))
	t.Cleanup(server.Close)
	for _, tc := range []struct {
		method, path, body, code string
		status                   int
	}{
		{"GET", "/healthz", "", "", 200},
		{"POST", "/legacy/transactions", "{}", "invalid_request", 400},
		{"GET", "/legacy/identities/missing.uid", "", "not_found", 404},
		{"GET", "/legacy/data/missing.data", "", "not_found", 404},
		{"GET", "/legacy/authorizations?data_id=missing.data&recipient=missing.uid", "", "not_found", 404},
		{"POST", "/v1/transactions", "{}", "invalid_request", 400},
		{"GET", "/v1/identities/missing.uid", "", "not_found", 404},
		{"GET", "/v1/data/missing.data", "", "not_found", 404},
		{"GET", "/v1/authorizations?data_id=missing.data&recipient=missing.uid", "", "not_found", 404},
	} {
		t.Run(tc.path, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, server.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			status, headers, body := sendHTTP(t, server.Client(), req)
			if status != tc.status || headers.Get("Content-Type") != "application/json" || headers.Get("DIP-Request-ID") != "" || headers.Get("Location") != "" {
				t.Fatalf("status=%d headers=%v body=%s", status, headers, body)
			}
			if tc.path == "/healthz" {
				assertJSON(t, body, `{"Status":"ok","backend":"file-development"}`)
				return
			}
			var problem map[string]any
			if err := json.Unmarshal(body, &problem); err != nil {
				t.Fatal(err)
			}
			message, ok := problem["error"].(string)
			if len(problem) != 3 || problem["code"] != tc.code || !ok || message == "" || problem["retryable"] != false {
				t.Fatalf("changed legacy error shape: %s", body)
			}
		})
	}
}

// The regression cases only read missing records or submit an invalid transaction.
type emptyTestStore struct{}

func (emptyTestStore) View() (domain.State, error) {
	return domain.NewState("test"), nil
}

func (emptyTestStore) Update(apply func(*domain.State) (domain.Result, error)) (domain.Result, error) {
	state := domain.NewState("test")
	return apply(&state)
}

func capabilityGET(t *testing.T, server *httptest.Server, query string, ids ...string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest("GET", server.URL+"/capabilities"+query, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		req.Header.Add("DIP-Request-ID", id)
	}
	return sendHTTP(t, server.Client(), req)
}

func sendHTTP(t *testing.T, client *http.Client, req *http.Request) (int, http.Header, []byte) {
	t.Helper()
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, response.Header, body
}

func assertJSON(t *testing.T, got []byte, want string) {
	t.Helper()
	var gotJSON, wantJSON any
	if err := json.Unmarshal(got, &gotJSON); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(want), &wantJSON); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotJSON, wantJSON) {
		t.Fatalf("response: %s\nwant: %s", got, want)
	}
}
