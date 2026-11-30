package opa

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

func TestEvaluateRequiresBooleanFromConfiguredVersion(t *testing.T) {
	const ref = "https://policy.dev.example/dis/labels/v1"
	for _, tc := range []struct {
		body    string
		allow   bool
		invalid bool
	}{
		{`{"result":{"version":"v1","allow":true}}`, true, false},
		{`{"result":{"version":"v1","allow":false}}`, false, false},
		{`{"result":{"version":"v2","allow":true}}`, false, true},
		{`{"result":{"version":"v1"}}`, false, true},
		{`{}`, false, true},
	} {
		t.Run(tc.body, func(t *testing.T) {
			engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, tc.body)
			}))
			defer engine.Close()
			client, err := New([]byte(fmt.Sprintf(`{"base_url":%q,"rules":{%q:{"version":"v1","decision_path":"/v1/data/dis/label_v1"}}}`, engine.URL, ref)))
			if err != nil {
				t.Fatal(err)
			}
			allow, err := client.Evaluate(context.Background(), domain.GrantPolicyEvaluation{Policy: domain.PolicyRecord{RuleRef: ref}})
			if allow != tc.allow || errors.Is(err, domain.ErrPolicyUnavailable) != tc.invalid {
				t.Fatalf("decision allow=%v err=%v", allow, err)
			}
		})
	}
}
