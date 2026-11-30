package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	ResourceRegister    = "resource.register"
	ResourceUpdate      = "resource.update"
	ResourcePublish     = "resource.publish"
	ResourceWithdraw    = "resource.withdraw"
	ResourceResolve     = "resource.resolve"
	ResourceUnpublished = "unpublished"
	ResourcePublished   = "published"
	ResourceWithdrawn   = "withdrawn"
	MaxResourceAudience = 64
)

var (
	ErrAuthentication        = errors.New("authentication required")
	ErrScopeDenied           = errors.New("scope denied")
	ErrRequestConflict       = errors.New("request conflict")
	ErrRevisionConflict      = errors.New("revision conflict")
	ErrUnsupportedConstraint = errors.New("unsupported constraint")
)

// ResourcePolicy is provisioned by the deployment, outside the caller's request.
type ResourcePolicy struct {
	DataZone string                    `json:"data_zone"`
	Bindings map[string]ControlBinding `json:"bindings"`
}

type ControlBinding struct {
	Actor        string   `json:"actor"`
	PublicKey    string   `json:"public_key"`
	SourceSystem string   `json:"source_system"`
	DataDOI      string   `json:"data_doi,omitempty"`
	IDSchemes    []string `json:"id_schemes,omitempty"`
}

func ParseResourcePolicy(raw []byte) (*ResourcePolicy, error) {
	var p ResourcePolicy
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF || !ValidResourceDOI(p.DataZone) || len(p.DataZone) > 95 || len(p.Bindings) == 0 {
		return nil, errors.New("invalid resource policy: expected data_zone and control bindings")
	}
	for ref, binding := range p.Bindings {
		_, err := decodeKey(binding.PublicKey)
		if !validHTTPSReference(ref) || !validName(binding.Actor) || err != nil || !validSource(binding.SourceSystem) ||
			(binding.DataDOI != "" && (!ValidResourceDOI(binding.DataDOI) || !strings.HasSuffix(binding.DataDOI, "."+p.DataZone))) {
			return nil, errors.New("invalid resource policy control binding")
		}
		seen := make(map[string]bool, len(binding.IDSchemes))
		for _, scheme := range binding.IDSchemes {
			if !validScheme(scheme) || seen[scheme] {
				return nil, errors.New("invalid id_schemes scope in resource policy")
			}
			seen[scheme] = true
		}
	}
	return &p, nil
}

type ResourceChange struct {
	ControlBasisRef  string           `json:"Control_Basis_Ref"`
	SourceSystem     string           `json:"Source_System,omitempty"`
	Descriptor       Descriptor       `json:"Descriptor,omitempty"`
	Changes          *ResourceChanges `json:"Changes,omitempty"`
	ExpectedRevision string           `json:"Expected_Revision,omitempty"`
	Visibility       *Visibility      `json:"Visibility,omitempty"`
}

type ResourceChanges struct {
	Descriptor Descriptor  `json:"Descriptor,omitempty"`
	Visibility *Visibility `json:"Visibility,omitempty"`
}

type Visibility struct {
	Mode             string             `json:"Mode"`
	Audience         []string           `json:"Audience,omitempty"`
	DescriptorFields []string           `json:"Descriptor_Fields,omitempty"`
	SourceMappings   []SourceDisclosure `json:"Source_Mappings,omitempty"`
}

// Keep the wire rule on presence intact before omitempty can discard an empty Audience.
func (v *Visibility) UnmarshalJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return ErrInvalid
	}
	fields := make(map[string]json.RawMessage, 4)
	for d.More() {
		tok, err := d.Token()
		name, ok := tok.(string)
		if err != nil || !ok || fields[name] != nil {
			return ErrInvalid
		}
		switch name {
		case "Mode", "Audience", "Descriptor_Fields", "Source_Mappings":
		default:
			return ErrInvalid
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return err
		}
		if bytes.Equal(value, []byte("null")) {
			return ErrInvalid
		}
		fields[name] = value
	}
	if _, err := d.Token(); err != nil {
		return err
	}
	type wire Visibility
	var decoded wire
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	if decoded.Mode == "public" && fields["Audience"] != nil {
		return ErrInvalid
	}
	if decoded.Mode == "restricted" {
		if err := validateAudience(decoded.Audience); err != nil {
			return err
		}
	}
	*v = Visibility(decoded)
	return nil
}

type Resource struct {
	SourceSystem     string       `json:"source_system"`
	ControlBasisRef  string       `json:"control_basis_ref"`
	Descriptor       Descriptor   `json:"descriptor"`
	Revision         uint64       `json:"revision"`
	Visibility       *Visibility  `json:"visibility,omitempty"`
	Publication      *Publication `json:"publication,omitempty"`
	Withdrawn        bool         `json:"withdrawn,omitempty"`
	ConfirmedSources []SourceKey  `json:"confirmed_sources,omitempty"`
}

// Publication is an independent, field-filtered copy of one draft revision.
type Publication struct {
	Revision   uint64             `json:"revision"`
	Visibility Visibility         `json:"visibility"`
	Descriptor Descriptor         `json:"descriptor"`
	Sources    []SourceDisclosure `json:"sources,omitempty"`
}

type ResourceVersion struct {
	DataDOI           string `json:"Data_DOI"`
	Revision          string `json:"Revision"`
	RegistrationState string `json:"Registration_State"`
	PublicationState  string `json:"Publication_State"`
	PublishedRevision string `json:"Published_Revision,omitempty"`
}

func (d DataIdentifier) ResourceVersion() ResourceVersion {
	v := ResourceVersion{DataDOI: d.ID, Revision: revisionName(d.Resource.Revision), RegistrationState: "registered", PublicationState: ResourceUnpublished}
	if p := d.Resource.Publication; p != nil {
		v.PublicationState = ResourcePublished
		v.PublishedRevision = revisionName(p.Revision)
	} else if d.Resource.Withdrawn {
		v.PublicationState = ResourceWithdrawn
	}
	return v
}

func revisionName(revision uint64) string { return "r" + strconv.FormatUint(revision, 10) }

func IsResourceMutation(op string) bool {
	return op == ResourceRegister || op == ResourceUpdate || op == ResourcePublish || op == ResourceWithdraw
}

func ValidDIPRequestID(id string) bool {
	return len(id) <= 256 && utf8.ValidString(id) && strings.TrimSpace(id) != "" && id == strings.TrimSpace(id) && strings.IndexFunc(id, unicode.IsControl) == -1
}

func NormalizeResourceDOI(doi string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, strings.TrimSuffix(doi, "."))
}

func ValidResourceDOI(doi string) bool {
	return len(doi) <= 128 && strings.Contains(doi, ".") && validName(doi) && net.ParseIP(doi) == nil
}

func validSource(s string) bool {
	return len(s) <= 256 && strings.TrimSpace(s) != "" && utf8.ValidString(s)
}

func validHTTPSReference(s string) bool {
	u, err := url.Parse(s)
	return len(s) <= 1024 && err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

func ReceiptAttributes(r Request) []string {
	if IsResourceMutation(r.Operation) {
		h := sha256.Sum256([]byte(r.RequestID))
		return []string{r.Actor, "O03", hex.EncodeToString(h[:])}
	}
	return []string{r.Actor, r.RequestID}
}

func ReceiptKey(r Request) string { return strings.Join(ReceiptAttributes(r), "|") }

// ResourceTarget is deterministic so every Fabric endorser reads the same key,
// including an absence read for a new registration and its MVCC protection.
func (p *ResourcePolicy) ResourceTarget(r Request) string {
	if r.Parameters.DataID != "" || r.Operation != ResourceRegister || p == nil {
		return r.Parameters.DataID
	}
	h := sha256.Sum256([]byte(ReceiptKey(r)))
	return hex.EncodeToString(h[:16]) + "." + p.DataZone
}

func resourceBinding(identity Identity, p *ResourceChange, policy *ResourcePolicy) (ControlBinding, error) {
	if p == nil || !validHTTPSReference(p.ControlBasisRef) {
		return ControlBinding{}, ErrInvalid
	}
	if policy == nil {
		return ControlBinding{}, ErrScopeDenied
	}
	binding, ok := policy.Bindings[p.ControlBasisRef]
	if !ok || binding.Actor != identity.ID || binding.PublicKey != identity.PublicKey || identity.Kind != "user" {
		return ControlBinding{}, ErrScopeDenied
	}
	return binding, nil
}

func applyResource(s *State, r Request, now int64, policy *ResourcePolicy) (DataIdentifier, error) {
	p := r.Parameters.Resource
	binding := policy.Bindings[p.ControlBasisRef] // Checked against the signer before receipt lookup.
	if r.Parameters.DataID != "" && !ValidResourceDOI(r.Parameters.DataID) {
		return DataIdentifier{}, ErrInvalid
	}
	id := policy.ResourceTarget(r)
	if r.Operation == ResourceRegister {
		if !validSource(p.SourceSystem) || p.Changes != nil || p.Visibility != nil || p.ExpectedRevision != "" {
			return DataIdentifier{}, ErrInvalid
		}
		if p.SourceSystem != binding.SourceSystem || r.Parameters.DataID != binding.DataDOI {
			return DataIdentifier{}, ErrScopeDenied
		}
		if err := p.Descriptor.validate(r.Actor); err != nil {
			return DataIdentifier{}, err
		}
		if _, exists := s.Data[id]; exists {
			return DataIdentifier{}, ErrRequestConflict
		}
		return DataIdentifier{ID: id, OwnerID: r.Actor, CreatedAt: now,
			Resource: &Resource{SourceSystem: p.SourceSystem, ControlBasisRef: p.ControlBasisRef, Descriptor: p.Descriptor, Revision: 1,
				ConfirmedSources: confirmedSources(p.Descriptor, s.Identities[r.Actor], id, policy)}}, nil
	}
	if !ValidResourceDOI(id) || p.SourceSystem != "" || p.Descriptor != nil {
		return DataIdentifier{}, ErrInvalid
	}
	d, exists := s.Data[id]
	if !exists || d.Resource == nil {
		return DataIdentifier{}, ErrNotFound
	}
	if d.OwnerID != r.Actor || d.Resource.ControlBasisRef != p.ControlBasisRef || binding.SourceSystem != d.Resource.SourceSystem ||
		(binding.DataDOI != "" && binding.DataDOI != d.ID) || !strings.HasSuffix(d.ID, "."+policy.DataZone) {
		return DataIdentifier{}, ErrScopeDenied
	}
	if p.ExpectedRevision != "" && p.ExpectedRevision != d.ResourceVersion().Revision {
		return DataIdentifier{}, ErrRevisionConflict
	}
	next := *d.Resource
	switch r.Operation {
	case ResourceUpdate:
		if p.Visibility != nil || p.Changes == nil || (len(p.Changes.Descriptor) == 0 && p.Changes.Visibility == nil) {
			return DataIdentifier{}, ErrInvalid
		}
		if len(p.Changes.Descriptor) != 0 {
			next.Descriptor = next.Descriptor.merge(p.Changes.Descriptor)
			if err := next.Descriptor.validate(r.Actor); err != nil {
				return DataIdentifier{}, err
			}
			if _, changed := p.Changes.Descriptor["Source_Identifiers"]; changed {
				next.ConfirmedSources = confirmedSources(next.Descriptor, s.Identities[r.Actor], id, policy)
			}
		}
		if v := p.Changes.Visibility; v != nil {
			if err := v.validate(); err != nil {
				return DataIdentifier{}, err
			}
			next.Visibility = v
		}
	case ResourcePublish:
		if p.Changes != nil || p.ExpectedRevision == "" || p.Visibility == nil || len(p.Visibility.DescriptorFields) == 0 {
			return DataIdentifier{}, ErrInvalid
		}
		published, err := makePublication(s, next, *p.Visibility)
		if err != nil {
			return DataIdentifier{}, err
		}
		next.Publication, next.Withdrawn = published, false
	case ResourceWithdraw:
		if p.Changes != nil || p.Visibility != nil {
			return DataIdentifier{}, ErrInvalid
		}
		next.Publication, next.Withdrawn = nil, true
	}
	if next.Revision == ^uint64(0) {
		return DataIdentifier{}, ErrRevisionConflict
	}
	next.Revision++
	d.Resource = &next
	return d, nil
}

// ResourceResolution is the disclosure-safe result at the storage boundary.
// Source and maintenance fields are present only in the controller's view.
type ResourceResolution struct {
	DataDOI           string     `json:"Data_DOI"`
	Descriptor        Descriptor `json:"Descriptor"`
	SourceSystem      string     `json:"Source_System,omitempty"`
	Revision          string     `json:"Revision,omitempty"`
	RegistrationState string     `json:"Registration_State,omitempty"`
	PublicationState  string     `json:"Publication_State,omitempty"`
	PublishedRevision string     `json:"Published_Revision,omitempty"`
}

// ResolveResource authenticates supplied credentials before checking existence.
func ResolveResource(s State, r Request, now int64) (ResourceResolution, error) {
	if r.Operation != ResourceResolve || r.Parameters.Source != nil || !ValidResourceDOI(r.Parameters.DataID) || !ValidDIPRequestID(r.RequestID) {
		return ResourceResolution{}, ErrInvalid
	}
	actor, err := resourceReader(s, r, now)
	if err != nil {
		return ResourceResolution{}, err
	}
	return resourceView(s.Data[r.Parameters.DataID], actor)
}

func resourceReader(s State, r Request, now int64) (string, error) {
	if r.Actor != "" || r.Domain != "" || r.Timestamp != 0 || r.Signature != "" {
		id, ok := s.Identities[r.Actor]
		if !ok || r.Domain != s.Domain || !fresh(r.Timestamp, now) {
			return "", ErrAuthentication
		}
		pub, keyErr := decodeKey(id.PublicKey)
		message, err := SigningBytes(r)
		if keyErr != nil || err != nil || !verifySignature(pub, message, r.Signature) {
			return "", ErrAuthentication
		}
	}
	return r.Actor, nil
}

func resourceView(d DataIdentifier, actor string) (ResourceResolution, error) {
	if d.Resource == nil {
		return ResourceResolution{}, ErrNotFound
	}
	if actor != "" && d.OwnerID == actor {
		v := d.ResourceVersion()
		return ResourceResolution{DataDOI: d.ID, Descriptor: d.Resource.Descriptor, SourceSystem: d.Resource.SourceSystem,
			Revision: v.Revision, RegistrationState: v.RegistrationState, PublicationState: v.PublicationState, PublishedRevision: v.PublishedRevision}, nil
	}
	return publishedResourceView(d, actor)
}

func publishedResourceView(d DataIdentifier, actor string) (ResourceResolution, error) {
	if d.Resource != nil && d.Resource.Publication != nil && d.Resource.Publication.Visibility.permits(actor) {
		p := d.Resource.Publication
		return ResourceResolution{DataDOI: d.ID, Descriptor: p.Descriptor}, nil
	}
	return ResourceResolution{}, ErrNotFound
}

func (v Visibility) validate() error {
	switch v.Mode {
	case "":
		return ErrInvalid
	case "public":
		if v.Audience != nil {
			return ErrInvalid
		}
	case "restricted":
		if err := validateAudience(v.Audience); err != nil {
			return err
		}
	default:
		return ErrUnsupportedConstraint
	}
	fields := make(map[string]bool, len(v.DescriptorFields))
	for _, field := range v.DescriptorFields {
		if field != "Object_Type" && field != "Label" {
			return ErrUnsupportedConstraint
		}
		if fields[field] {
			return ErrInvalid
		}
		fields[field] = true
	}
	if err := validateSourceDisclosure(v.SourceMappings); err != nil {
		return err
	}
	return nil
}

func validateAudience(audience []string) error {
	if len(audience) == 0 || len(audience) > MaxResourceAudience {
		return ErrInvalid
	}
	seen := make(map[string]bool, len(audience))
	for _, name := range audience {
		canonical := NormalizeResourceDOI(name)
		if !ValidResourceDOI(canonical) || seen[canonical] {
			return ErrInvalid
		}
		seen[canonical] = true
	}
	return nil
}

func (v Visibility) permits(actor string) bool {
	switch v.Mode {
	case "public":
		return true
	case "restricted":
		for _, name := range v.Audience {
			if actor != "" && actor == name {
				return true
			}
		}
	}
	return false
}

func makePublication(s *State, draft Resource, visibility Visibility) (*Publication, error) {
	if err := visibility.validate(); err != nil {
		return nil, err
	}
	audience, err := registeredAudience(s, visibility.Audience)
	if err != nil {
		return nil, err
	}
	selection := make(Descriptor, len(visibility.DescriptorFields))
	for _, field := range visibility.DescriptorFields {
		value, exists := draft.Descriptor[field]
		if !exists {
			return nil, ErrInvalid
		}
		selection[field] = bytes.Clone(value)
	}
	sources, err := publishedSourceMappings(s, draft, visibility.SourceMappings)
	if err != nil {
		return nil, err
	}
	return &Publication{Revision: draft.Revision, Visibility: Visibility{Mode: visibility.Mode, Audience: audience}, Descriptor: selection, Sources: sources}, nil
}

func registeredAudience(s *State, names []string) ([]string, error) {
	var audience []string
	for _, name := range names {
		id := NormalizeResourceDOI(name)
		if _, exists := s.Identities[id]; !exists {
			return nil, ErrUnsupportedConstraint
		}
		audience = append(audience, id)
	}
	return audience, nil
}

// Descriptor keeps the DIP field names and accepts only the supported field types.
// Nested JSON is canonicalized for signature and business-retry comparison.
type Descriptor map[string]json.RawMessage

func (d *Descriptor) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	for name, value := range fields {
		var item any
		decoder := json.NewDecoder(bytes.NewReader(value))
		decoder.UseNumber()
		if err := decoder.Decode(&item); err != nil {
			return err
		}
		canonical, err := json.Marshal(item)
		if err != nil {
			return err
		}
		fields[name] = canonical
	}
	*d = fields
	return nil
}

func (d Descriptor) merge(patch Descriptor) Descriptor {
	out := Descriptor{}
	for name, value := range d {
		out[name] = value
	}
	for name, value := range patch {
		out[name] = value
	}
	return out
}

func (d Descriptor) validate(actor string) error {
	var objectType string
	if json.Unmarshal(d["Object_Type"], &objectType) != nil || strings.TrimSpace(objectType) == "" {
		return fmt.Errorf("%w: Descriptor.Object_Type is required", ErrInvalid)
	}
	var size int
	for field, raw := range d {
		size += len(field) + len(raw)
		if bytes.Equal(raw, []byte("null")) {
			return ErrInvalid
		}
		switch field {
		case "Object_Type", "Label", "Controller_DOI", "Params_Schema_Ref", "Application_Requirements_Ref":
			var text string
			if json.Unmarshal(raw, &text) != nil {
				return ErrInvalid
			}
			if field == "Controller_DOI" && text != actor {
				return ErrScopeDenied
			}
			if strings.HasSuffix(field, "_Ref") && !validHTTPSReference(text) {
				return ErrInvalid
			}
		case "Field_Descriptions":
			var values map[string]*string
			if json.Unmarshal(raw, &values) != nil {
				return ErrInvalid
			}
			for _, v := range values {
				if v == nil {
					return ErrInvalid
				}
			}
		case "Data_Actions":
			var values []string
			if json.Unmarshal(raw, &values) != nil {
				return ErrInvalid
			}
			for _, v := range values {
				if strings.TrimSpace(v) == "" {
					return ErrInvalid
				}
			}
		case "Authorizations":
			// This profile has no verified rights vocabulary for joint control.
			return ErrUnsupportedConstraint
		case "DLR", "Digest", "Source_Identifiers", "Relations", "Registration_Data", "Classification_And_Grading", "Derivation":
			if err := validateDescriptorCompound(field, raw); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: unrecognized Descriptor field", ErrInvalid)
		}
	}
	if size > 32<<10 {
		return ErrInvalid
	}
	return nil
}

func validateDescriptorCompound(field string, raw json.RawMessage) error {
	var objects []map[string]json.RawMessage
	var required []string
	switch field {
	case "DLR":
		required = []string{"Endpoint_URI", "Endpoint_Purpose"}
	case "Source_Identifiers":
		required = []string{"Source_System", "ID_Scheme", "Native_ID", "Confirmation_Ref"}
	case "Relations":
		required = []string{"Data_DOI", "Relation_Type", "Confirmation_Ref"}
	case "Classification_And_Grading":
		required = []string{"Scheme_ID", "Issuer_DOI", "Applies_To"}
	case "Digest", "Registration_Data", "Derivation":
		var object map[string]json.RawMessage
		if json.Unmarshal(raw, &object) != nil || object == nil {
			return ErrInvalid
		}
		objects = []map[string]json.RawMessage{object}
		if field == "Digest" {
			required = []string{"Algorithm", "Digest_Value", "Covers"}
		} else if field == "Derivation" {
			required = []string{"Execution_Ref"}
			var refs []string
			if json.Unmarshal(object["Input_Refs"], &refs) != nil || refs == nil {
				return ErrInvalid
			}
			for _, ref := range refs {
				if !validHTTPSReference(ref) {
					return ErrInvalid
				}
			}
		}
	}
	if objects == nil && json.Unmarshal(raw, &objects) != nil {
		return ErrInvalid
	}
	for _, object := range objects {
		if object == nil {
			return ErrInvalid
		}
		fields := required
		if field == "Classification_And_Grading" {
			if object["Class_Code"] == nil && object["Grade_Code"] == nil {
				return ErrInvalid
			}
			fields = append([]string(nil), required...)
			for _, name := range []string{"Class_Code", "Grade_Code"} {
				if object[name] != nil {
					fields = append(fields, name)
				}
			}
		}
		for _, name := range fields {
			var value string
			if json.Unmarshal(object[name], &value) != nil || strings.TrimSpace(value) == "" {
				return ErrInvalid
			}
			if (strings.HasSuffix(name, "_Ref") || name == "Endpoint_URI") && !validHTTPSReference(value) {
				return ErrInvalid
			}
			if strings.HasSuffix(name, "_DOI") && !ValidResourceDOI(NormalizeResourceDOI(value)) {
				return ErrInvalid
			}
			if name == "Digest_Value" {
				if _, err := hex.DecodeString(value); err != nil || strings.ToLower(value) != value {
					return ErrInvalid
				}
			}
		}
	}
	return nil
}
