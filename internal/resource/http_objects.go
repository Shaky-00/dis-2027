package resource

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

type ObjectReader interface {
	ReadObject(context.Context, string) ([]byte, error)
}

type HTTPObjects struct {
	base     string
	ids      map[string]string
	client   *http.Client
	fallback ObjectReader
}

var nativeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)

// NewHTTPObjects routes mapped DOIs to one operator-configured HTTP origin.
func NewHTTPObjects(raw []byte, fallback ObjectReader) (*HTTPObjects, error) {
	var config struct {
		BaseURL   string            `json:"base_url"`
		TimeoutMS *int              `json:"timeout_ms"`
		Objects   map[string]string `json:"objects"`
	}
	parser := json.NewDecoder(bytes.NewReader(raw))
	parser.DisallowUnknownFields()
	if parser.Decode(&config) != nil || parser.Decode(new(any)) != io.EOF || len(config.Objects) == 0 {
		return nil, errors.New("invalid HTTP resource configuration")
	}
	origin, err := url.Parse(config.BaseURL)
	if err != nil || origin.Hostname() == "" || origin.User != nil || origin.Opaque != "" ||
		(origin.Path != "" && origin.Path != "/") || origin.ForceQuery || origin.RawQuery != "" ||
		strings.Contains(config.BaseURL, "#") ||
		(origin.Scheme != "https" && !(origin.Scheme == "http" && net.ParseIP(origin.Hostname()).IsLoopback())) {
		return nil, errors.New("HTTP resource base_url must be an HTTPS origin or a loopback HTTP origin")
	}
	for doi, id := range config.Objects {
		if !domain.ValidResourceDOI(doi) || !nativeID.MatchString(id) {
			return nil, errors.New("invalid DOI or native ID in HTTP resource mapping")
		}
	}
	timeout := 2 * time.Second
	if config.TimeoutMS != nil {
		if *config.TimeoutMS < 1 || *config.TimeoutMS > 10000 {
			return nil, errors.New("HTTP resource timeout_ms must be from 1 to 10000")
		}
		timeout = time.Duration(*config.TimeoutMS) * time.Millisecond
	}
	transport := &http.Transport{
		DialContext: (&net.Dialer{Timeout: timeout}).DialContext, IdleConnTimeout: 30 * time.Second,
		MaxIdleConns: 8, MaxResponseHeaderBytes: 32 << 10,
	}
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return &HTTPObjects{base: strings.TrimSuffix(config.BaseURL, "/"), ids: config.Objects, client: client, fallback: fallback}, nil
}

func (h *HTTPObjects) CloseIdleConnections() { h.client.CloseIdleConnections() }

func (h *HTTPObjects) ReadObject(ctx context.Context, doi string) ([]byte, error) {
	id, mapped := h.ids[doi]
	if !mapped {
		if h.fallback != nil {
			return h.fallback.ReadObject(ctx, doi)
		}
		return nil, domain.ErrDirectUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.base+"/records/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, domain.ErrHTTPSourceUnavailable
	}
	req.Header.Set("Accept", "application/json")
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, domain.ErrHTTPSourceUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, domain.ErrHTTPSourceUnavailable
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || resp.ContentLength > maxObjectBytes {
		return nil, domain.ErrDeliveryDenied
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxObjectBytes+1))
	if err != nil {
		return nil, domain.ErrHTTPSourceUnavailable
	}
	if len(body) > maxObjectBytes {
		return nil, domain.ErrDeliveryDenied
	}
	return body, nil
}
