package opa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

type rule struct {
	Version string `json:"version"`
	Path    string `json:"decision_path"`
}

type Client struct {
	base  string
	rules map[string]rule
	http  *http.Client
}

var decisionPath = regexp.MustCompile(`^/v1/data(?:/[A-Za-z_][A-Za-z_0-9]*)+$`)
var versionID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func New(raw []byte) (*Client, error) {
	var cfg struct {
		BaseURL string          `json:"base_url"`
		Rules   map[string]rule `json:"rules"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF || len(cfg.Rules) == 0 {
		return nil, errors.New("OPA configuration requires base_url and a non-empty rules catalog")
	}
	base, err := url.Parse(cfg.BaseURL)
	if err != nil || base.Hostname() == "" || base.User != nil || base.ForceQuery || base.RawQuery != "" ||
		strings.Contains(cfg.BaseURL, "#") || (base.Path != "" && base.Path != "/") ||
		(base.Scheme != "https" && !(base.Scheme == "http" && net.ParseIP(base.Hostname()).IsLoopback())) {
		return nil, errors.New("OPA base_url must be an HTTPS origin or a loopback HTTP origin")
	}
	paths := make(map[string]bool, len(cfg.Rules))
	for ref, entry := range cfg.Rules {
		u, err := url.Parse(ref)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
			u.ForceQuery || u.RawQuery != "" || strings.Contains(ref, "#") ||
			!versionID.MatchString(entry.Version) || path.Base(u.Path) != entry.Version ||
			!decisionPath.MatchString(entry.Path) || paths[entry.Path] {
			return nil, errors.New("OPA rule needs a versioned HTTPS Rule_Ref and a unique decision path")
		}
		paths[entry.Path] = true
	}
	return &Client{
		base: strings.TrimSuffix(cfg.BaseURL, "/"), rules: cfg.Rules,
		http: &http.Client{
			Timeout:       2 * time.Second,
			Transport:     &http.Transport{MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second, MaxResponseHeaderBytes: 16 << 10},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *Client) Accepts(ref string) bool {
	_, ok := c.rules[ref]
	return ok
}

func (c *Client) Evaluate(ctx context.Context, check domain.GrantPolicyEvaluation) (bool, error) {
	entry, ok := c.rules[check.Policy.RuleRef]
	if !ok {
		return false, domain.ErrPolicyUnavailable
	}
	body, err := json.Marshal(struct {
		Input domain.GrantPolicyInput `json:"input"`
	}{check.Input})
	if err != nil {
		return false, domain.ErrPolicyUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+entry.Path, bytes.NewReader(body))
	if err != nil {
		return false, domain.ErrPolicyUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return false, domain.ErrPolicyUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, domain.ErrPolicyUnavailable
	}
	const maxDecisionSize = 16 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDecisionSize+1))
	var result struct {
		Result *struct {
			Allow           *bool  `json:"allow"`
			AllowDelegation *bool  `json:"allow_delegation"`
			Version         string `json:"version"`
		} `json:"result"`
	}
	if err != nil || len(raw) > maxDecisionSize || json.Unmarshal(raw, &result) != nil ||
		result.Result == nil || result.Result.Allow == nil || result.Result.Version != entry.Version {
		return false, domain.ErrPolicyUnavailable
	}
	if scope := check.Input.Grant.DelegableScope; scope != nil && len(scope.Actions) != 0 {
		return *result.Result.Allow && result.Result.AllowDelegation != nil && *result.Result.AllowDelegation, nil
	}
	return *result.Result.Allow, nil
}
