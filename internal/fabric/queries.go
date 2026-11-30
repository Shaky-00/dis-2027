package fabric

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"github.com/hyperledger/fabric-gateway/pkg/client"
	gateway "github.com/hyperledger/fabric-protos-go-apiv2/gateway"
	"google.golang.org/protobuf/proto"
)

func (b *Backend) GetIdentity(id string) (domain.Identity, error) {
	var v domain.Identity
	raw, e := b.contract.EvaluateTransaction("GetIdentity", id)
	if e != nil {
		if strings.Contains(e.Error(), "not found") {
			return v, domain.ErrNotFound
		}
		return v, e
	}
	e = json.Unmarshal(raw, &v)
	return v, e
}
func (b *Backend) GetData(id string) (domain.DataIdentifier, error) {
	var v domain.DataIdentifier
	raw, e := b.contract.EvaluateTransaction("GetData", id)
	if e != nil {
		if strings.Contains(e.Error(), "not found") {
			return v, domain.ErrNotFound
		}
		return v, e
	}
	e = json.Unmarshal(raw, &v)
	return v, e
}

func (b *Backend) ResolveResource(request domain.Request) (domain.ResourceResolution, error) {
	var data domain.ResourceResolution
	raw, err := json.Marshal(request)
	if err != nil {
		return data, err
	}
	response, err := b.queryDirectoryPeer("ResolveResource", string(raw))
	if err != nil {
		return data, err
	}
	err = json.Unmarshal(response, &data)
	return data, err
}

func (b *Backend) ResourceChangesEnabled() bool {
	raw, err := b.queryDirectoryPeer("ResourceChangesEnabled")
	var enabled bool
	return err == nil && json.Unmarshal(raw, &enabled) == nil && enabled
}

func (b *Backend) SourceResolutionEnabled() bool {
	raw, err := b.queryDirectoryPeer("SourceResolutionEnabled")
	var enabled bool
	return err == nil && json.Unmarshal(raw, &enabled) == nil && enabled
}

func (b *Backend) ResolveSource(request domain.Request) (domain.SourceResolution, error) {
	var resolved domain.SourceResolution
	raw, err := json.Marshal(request)
	if err != nil {
		return resolved, err
	}
	response, err := b.queryDirectoryPeer("ResolveSource", string(raw))
	if err != nil {
		return resolved, err
	}
	err = json.Unmarshal(response, &resolved)
	return resolved, err
}

// The directory uses the same peer endpoint that acknowledges O03 commits.
// Gateway Evaluate can route to another peer. A lagging peer could otherwise
// serve a snapshot that this endpoint has already withdrawn.
func (b *Backend) queryDirectoryPeer(function string, args ...string) ([]byte, error) {
	proposal, err := b.contract.NewProposal(function, client.WithArguments(args...))
	if err != nil {
		return nil, err
	}
	serialized, err := proposal.Bytes()
	if err != nil {
		return nil, err
	}
	var proposed gateway.ProposedTransaction
	if err := proto.Unmarshal(serialized, &proposed); err != nil {
		return nil, err
	}
	signed := proposed.GetProposal()
	if signed == nil {
		return nil, fmt.Errorf("missing signed directory proposal")
	}
	signed.Signature, err = b.sign(proposal.Digest())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	response, err := b.endorser.ProcessProposal(ctx, signed)
	if err != nil {
		return nil, err
	}
	result := response.GetResponse()
	if result.GetStatus() != 200 {
		if err := knownChaincodeError(result.GetMessage()); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("directory peer returned status %d", result.GetStatus())
	}
	return result.GetPayload(), nil
}
func (b *Backend) GetAuthorization(data, recipient string) (domain.AuthorizationRecord, error) {
	var v domain.AuthorizationRecord
	raw, e := b.contract.EvaluateTransaction("GetAuthorization", data, recipient)
	if e != nil {
		if strings.Contains(e.Error(), "not found") {
			return v, domain.ErrNotFound
		}
		return v, e
	}
	e = json.Unmarshal(raw, &v)
	return v, e
}

// Domain reads deployment metadata without loading the business-state snapshot.
func (b *Backend) Domain() (string, error) {
	raw, err := b.contract.EvaluateTransaction("GetDomain")
	if err != nil {
		return "", err
	}
	var name string
	err = json.Unmarshal(raw, &name)
	return name, err
}
