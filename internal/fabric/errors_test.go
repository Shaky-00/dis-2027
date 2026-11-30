package fabric

import (
	"errors"
	"fmt"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"github.com/hyperledger/fabric-gateway/pkg/client"
	gateway "github.com/hyperledger/fabric-protos-go-apiv2/gateway"
	peer "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"testing"
)

func TestCommitConflictClassification(t *testing.T) {
	for _, code := range []peer.TxValidationCode{peer.TxValidationCode_MVCC_READ_CONFLICT, peer.TxValidationCode_PHANTOM_READ_CONFLICT} {
		original := &client.CommitError{TransactionID: "test-transaction", Code: code}
		if err := classify(fmt.Errorf("submit: %w", original)); !errors.Is(err, domain.ErrConflict) || !errors.Is(err, domain.ErrLedgerConflict) {
			t.Fatalf("%v: %v", code, err)
		}
	}
	original := &client.CommitError{TransactionID: "test-transaction", Code: peer.TxValidationCode_ENDORSEMENT_POLICY_FAILURE}
	if errors.Is(classify(original), domain.ErrConflict) {
		t.Fatal("policy failure classified as retryable conflict")
	}
}

func TestResourceChaincodeErrorClassification(t *testing.T) {
	for _, want := range []error{domain.ErrAuthentication, domain.ErrScopeDenied, domain.ErrNotFound, domain.ErrRevisionConflict, domain.ErrRequestConflict, domain.ErrUnsupportedConstraint} {
		t.Run(want.Error(), func(t *testing.T) {
			grpc, err := status.New(codes.Aborted, "transaction failed").WithDetails(&gateway.ErrorDetail{Message: "chaincode response 500: " + want.Error()})
			if err != nil {
				t.Fatal(err)
			}
			if got := classifyChaincodeError(grpc.Err()); !errors.Is(got, want) {
				t.Fatalf("want %v, got %v", want, got)
			}
		})
	}
	transport := status.Error(codes.Unavailable, "peer not found")
	if errors.Is(classifyChaincodeError(transport), domain.ErrNotFound) {
		t.Fatal("transport outage misclassified as a hidden or missing record")
	}
}
