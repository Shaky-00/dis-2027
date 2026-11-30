package dns

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	mdns "github.com/miekg/dns"
	"net"
	"sort"
	"strings"
)

const TTL = 3600

func IdentityName(id string) bool {
	return strings.HasSuffix(id, ".uid") && strings.Count(id, ".") == 1
}
func AuthorizationName(a domain.AuthorizationRecord) string {
	return strings.TrimSuffix(a.Recipient, ".uid") + "." + a.DataID + "."
}
func header(name string, kind uint16) mdns.RR_Header {
	return mdns.RR_Header{Name: mdns.Fqdn(name), Rrtype: kind, Class: mdns.ClassINET, Ttl: TTL}
}
func text(name, value string) *mdns.TXT {
	chunks := []string{}
	for len(value) > 200 {
		chunks = append(chunks, value[:200])
		value = value[200:]
	}
	chunks = append(chunks, value)
	return &mdns.TXT{Hdr: header(name, mdns.TypeTXT), Txt: chunks}
}
func base(zone string, serial uint32, address net.IP) []mdns.RR {
	return []mdns.RR{
		&mdns.SOA{Hdr: header(zone, mdns.TypeSOA), Ns: "ns." + zone, Mbox: "hostmaster." + zone, Serial: serial, Refresh: 60, Retry: 30, Expire: 86400, Minttl: 60},
		&mdns.NS{Hdr: header(zone, mdns.TypeNS), Ns: "ns." + zone},
		&mdns.A{Hdr: header("ns."+zone, mdns.TypeA), A: address},
	}
}

// Project implements Dominate's CERT/TXT, RP/URI/TXT, and authorization TXT mapping.
func Project(s domain.State, nsAddress ...string) (map[string][]mdns.RR, error) {
	address := net.ParseIP("127.0.0.1").To4()
	if len(nsAddress) > 1 {
		return nil, fmt.Errorf("expected one NS IPv4 address")
	}
	if len(nsAddress) == 1 {
		address = net.ParseIP(nsAddress[0]).To4()
		if address == nil {
			return nil, fmt.Errorf("NS glue address must be IPv4")
		}
	}
	if s.Sequence >= uint64(^uint32(0)) {
		return nil, fmt.Errorf("DNS serial exhausted")
	}
	serial := uint32(s.Sequence) + 1
	zones := map[string][]mdns.RR{"uid.": base("uid.", serial, address), "data.": base("data.", serial, address)}
	for _, id := range s.Identities {
		if !IdentityName(id.ID) {
			return nil, fmt.Errorf("identity outside uid zone: %s", id.ID)
		}
		pub, e := base64.StdEncoding.DecodeString(id.PublicKey)
		if e != nil || len(pub) != 32 {
			return nil, fmt.Errorf("invalid public key")
		}
		// CERT OID format: length, DER OID value (1.3.101.112), and raw Ed25519 key.
		payload := append([]byte{3, 0x2b, 0x65, 0x70}, pub...)
		zones["uid."] = append(zones["uid."], &mdns.CERT{Hdr: header(id.ID, mdns.TypeCERT), Type: 254, KeyTag: 0, Algorithm: 0, Certificate: base64.StdEncoding.EncodeToString(payload)}, text(id.ID, "Ed25519"))
	}
	for _, d := range s.Data {
		if d.Resource != nil {
			continue
		}
		if !strings.HasSuffix(d.ID, ".data") || strings.Count(d.ID, ".") != 1 {
			return nil, fmt.Errorf("invalid data name: %s", d.ID)
		}
		zones["data."] = append(zones["data."], &mdns.RP{Hdr: header(d.ID, mdns.TypeRP), Mbox: mdns.Fqdn(d.OwnerID), Txt: "."}, &mdns.URI{Hdr: header(d.ID, mdns.TypeURI), Priority: 0, Weight: 0, Target: d.Address}, text(d.ID, d.DataSig))

	}
	for _, a := range s.Authorizations {
		if s.Data[a.DataID].Resource != nil {
			continue
		}
		if !IdentityName(a.Recipient) {
			return nil, fmt.Errorf("invalid authorization recipient")
		}
		// Keep the DNS contract separate from the ledger and signed API schema.
		b, e := json.Marshal(struct {
			DataID      string                     `json:"data_id"`
			OwnerID     string                     `json:"owner_id"`
			Recipient   string                     `json:"recipient"`
			Status      domain.AuthorizationStatus `json:"status"`
			Permissions []string                   `json:"permissions"`
			IssuedAt    int64                      `json:"issued_at"`
			ExpiredAt   int64                      `json:"expired_at"`
		}{a.DataID, a.OwnerID, a.Recipient, a.Status, a.Permissions, a.IssuedAt, a.ExpiresAt})
		if e != nil {
			return nil, e
		}
		zones["data."] = append(zones["data."], text(AuthorizationName(a), string(b)))
	}
	for _, records := range zones {
		sort.Slice(records, func(i, j int) bool { return records[i].String() < records[j].String() })
	}
	return zones, nil
}
func Digest(s domain.State) (string, error) {
	s = publicState(s)
	s.Receipts = nil
	b, e := json.Marshal(s)
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// publicState keeps unpublished O03 records out of DNS-side object caches.
func publicState(s domain.State) domain.State {
	s.SubjectAssociations, s.Applications, s.Grants = nil, nil, nil
	s.GrantChanges, s.DataReleases = nil, nil
	s.Policies = nil
	for _, d := range s.Data {
		if d.Resource == nil {
			continue
		}
		data := make(map[string]domain.DataIdentifier, len(s.Data))
		for k, v := range s.Data {
			if v.Resource == nil {
				data[k] = v
			}
		}
		auth := make(map[string]domain.AuthorizationRecord, len(s.Authorizations))
		for k, v := range s.Authorizations {
			if s.Data[v.DataID].Resource == nil {
				auth[k] = v
			}
		}
		s.Data, s.Authorizations = data, auth
		break
	}
	return s
}
