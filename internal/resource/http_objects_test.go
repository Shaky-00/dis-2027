package resource

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

const mappedDOI = "sample-http.data.dev.example"

func TestHTTPObjectsUsesConfiguredNativeID(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/records/00123" || r.Header.Get("Authorization") != "" ||
			r.Header.Get("DIS-Signature") != "" || r.Header.Get("Accept") != "application/json" {
			t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = fmt.Fprint(w, `{"label":"sample","internal_note":"fixture"}`)
	}))
	defer upstream.Close()
	reader := httpTestReader(t, upstream.URL, 2000)
	loaded, err := reader.ReadObject(context.Background(), mappedDOI)
	if err != nil || !strings.Contains(string(loaded), "internal_note") {
		t.Fatalf("content not loaded: %q, %v", loaded, err)
	}
	if _, err := reader.ReadObject(context.Background(), "unmapped.data.dev.example"); !errors.Is(err, domain.ErrDirectUnavailable) {
		t.Fatalf("unexpected unmapped error: %v", err)
	}
}

func TestHTTPObjectsRejectsUnsafeOrUnavailableUpstream(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		want    error
	}{
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/records/00123" {
				t.Error("redirect reached a second URL")
			}
			http.Redirect(w, r, "/redirected", http.StatusFound)
		}, domain.ErrHTTPSourceUnavailable},
		{"timeout", func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}, domain.ErrHTTPSourceUnavailable},
		{"wrong-media", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, "fixture")
		}, domain.ErrDeliveryDenied},
		{"large-body", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, strings.Repeat("x", maxObjectBytes+1))
		}, domain.ErrDeliveryDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(tc.handler)
			defer upstream.Close()
			timeout := 2000
			if tc.name == "timeout" {
				timeout = 50
			}
			reader := httpTestReader(t, upstream.URL, timeout)
			if body, err := reader.ReadObject(context.Background(), mappedDOI); len(body) != 0 || !errors.Is(err, tc.want) {
				t.Fatalf("upstream failure returned %d bytes or wrong error: %v", len(body), err)
			}
		})
	}
}

func httpTestReader(t *testing.T, base string, timeout int) *HTTPObjects {
	t.Helper()
	config := fmt.Sprintf(`{"base_url":%q,"timeout_ms":%d,"objects":{%q:"00123"}}`, base, timeout, mappedDOI)
	reader, err := NewHTTPObjects([]byte(config), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.CloseIdleConnections)
	return reader
}
