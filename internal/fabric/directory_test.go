package fabric

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"github.com/hyperledger/fabric-gateway/pkg/client"
	peer "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

func TestDirectoryUsesPinnedPeerProposal(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	sign := func(digest []byte) ([]byte, error) { return ed25519.Sign(key, digest), nil }
	conn := &directoryPeerFixture{t: t, key: key.Public().(ed25519.PublicKey)}
	gw, err := client.Connect(directoryClientIdentity{}, client.WithSign(sign), client.WithClientConnection(conn))
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	b := &Backend{contract: gw.GetNetwork("directory-channel").GetContract("dis"), endorser: peer.NewEndorserClient(conn), sign: sign}
	if !b.ResourceChangesEnabled() {
		t.Fatal("configured peer was not discovered")
	}
	if !b.SourceResolutionEnabled() {
		t.Fatal("configured source resolution was not discovered")
	}
	got, err := b.ResolveResource(domain.Request{Operation: domain.ResourceResolve, RequestID: "lookup", Parameters: domain.Parameters{DataID: "item.data.lab.example"}})
	if err != nil || got.DataDOI != "item.data.lab.example" || string(got.Descriptor["Label"]) != `"Public"` || got.SourceSystem != "" {
		t.Fatalf("unexpected peer resolution: %+v %v", got, err)
	}
	source, err := b.ResolveSource(domain.Request{Operation: domain.ResourceResolveSource, RequestID: "native", Parameters: domain.Parameters{Source: &domain.SourceKey{SourceSystem: "source.example", IDScheme: "catalog", NativeID: "00123"}}})
	if err != nil || len(source.Candidates) != 2 {
		t.Fatalf("source candidates: %+v %v", source, err)
	}
	conn.hidden = true
	if _, err := b.ResolveResource(domain.Request{}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("hidden object: %v", err)
	}
}

type directoryClientIdentity struct{}

func (directoryClientIdentity) MspID() string       { return "DirectoryMSP" }
func (directoryClientIdentity) Credentials() []byte { return []byte("test identity") }

type directoryPeerFixture struct {
	t      *testing.T
	key    ed25519.PublicKey
	hidden bool
}

func (f *directoryPeerFixture) Invoke(_ context.Context, method string, request, reply any, _ ...grpc.CallOption) error {
	f.t.Helper()
	if method != peer.Endorser_ProcessProposal_FullMethodName {
		f.t.Fatalf("directory query was routed through %s", method)
	}
	signed := request.(*peer.SignedProposal)
	digest := sha256.Sum256(signed.ProposalBytes)
	if !ed25519.Verify(f.key, digest[:], signed.Signature) {
		f.t.Fatal("directory proposal has an invalid signature")
	}
	var proposal peer.Proposal
	var payload peer.ChaincodeProposalPayload
	var invocation peer.ChaincodeInvocationSpec
	if proto.Unmarshal(signed.ProposalBytes, &proposal) != nil || proto.Unmarshal(proposal.Payload, &payload) != nil || proto.Unmarshal(payload.Input, &invocation) != nil {
		f.t.Fatal("broken directory proposal payload")
	}
	response := reply.(*peer.ProposalResponse)
	switch args := invocation.GetChaincodeSpec().GetInput().GetArgs(); string(args[0]) {
	case "ResourceChangesEnabled", "SourceResolutionEnabled":
		response.Response = &peer.Response{Status: 200, Payload: []byte("true")}
	case "ResolveResource":
		if len(args) != 2 {
			f.t.Fatal("missing resolution request")
		}
		if f.hidden {
			response.Response = &peer.Response{Status: 500, Message: "chaincode response: not found"}
		} else {
			response.Response = &peer.Response{Status: 200, Payload: []byte(`{"Data_DOI":"item.data.lab.example","Descriptor":{"Label":"Public"}}`)}
		}
	case "ResolveSource":
		if len(args) != 2 {
			f.t.Fatal("missing source query")
		}
		response.Response = &peer.Response{Status: 200, Payload: []byte(`{"Candidates":[{"Data_DOI":"a.data.example","Source_System":"source.example"},{"Data_DOI":"b.data.example","Source_System":"source.example"}]}`)}
	default:
		f.t.Fatalf("unexpected directory operation %s", args[0])
	}
	return nil
}

func (*directoryPeerFixture) NewStream(context.Context, *grpc.StreamDesc, string, ...grpc.CallOption) (grpc.ClientStream, error) {
	return nil, errors.New("unexpected stream")
}
