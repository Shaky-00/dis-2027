package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

const ResourceResolveSource = "resource.resolve-source"

// SourceKey uses exact string equality for the configured source and scheme.
type SourceKey struct {
	SourceSystem string `json:"Source_System"`
	IDScheme     string `json:"ID_Scheme"`
	NativeID     string `json:"Native_ID"`
}

func (k SourceKey) valid() bool {
	return validSource(k.SourceSystem) && validScheme(k.IDScheme) && len(k.NativeID) <= 1024 && utf8.ValidString(k.NativeID) && strings.TrimSpace(k.NativeID) != ""
}

func validScheme(s string) bool { return len(s) <= 128 && validSource(s) }

// IndexKey is an unambiguous, bounded ledger key, including all three components.
func (k SourceKey) IndexKey() string {
	raw, _ := json.Marshal(k) // Only strings.
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

type SourceDisclosure struct {
	SourceKey
	Audience []string `json:"Audience"`
}

type sourceDeclaration struct {
	SourceKey
	ConfirmationRef string `json:"Confirmation_Ref"`
}

func (p *ResourcePolicy) SourceResolutionEnabled() bool {
	if p != nil {
		for _, b := range p.Bindings {
			if len(b.IDSchemes) != 0 {
				return true
			}
		}
	}
	return false
}

func confirmedSources(descriptor Descriptor, actor Identity, dataDOI string, p *ResourcePolicy) []SourceKey {
	var declarations []sourceDeclaration
	if json.Unmarshal(descriptor["Source_Identifiers"], &declarations) != nil {
		return nil
	}
	var confirmed []SourceKey
	seen := make(map[SourceKey]bool, len(declarations))
	for _, claim := range declarations {
		b, ok := p.Bindings[claim.ConfirmationRef]
		// The reference only identifies the preconfigured authority. The O03
		// signature proves this actor confirmed this particular mapping.
		if !ok || !claim.SourceKey.valid() || seen[claim.SourceKey] || b.Actor != actor.ID || b.PublicKey != actor.PublicKey ||
			b.SourceSystem != claim.SourceSystem || !slices.Contains(b.IDSchemes, claim.IDScheme) || (b.DataDOI != "" && b.DataDOI != dataDOI) {
			continue
		}
		seen[claim.SourceKey] = true
		confirmed = append(confirmed, claim.SourceKey)
	}
	return confirmed
}

func validateSourceDisclosure(mappings []SourceDisclosure) error {
	seen := make(map[SourceKey]bool, len(mappings))
	var total int
	for _, m := range mappings {
		total += len(m.Audience)
		if total > MaxResourceAudience || !m.SourceKey.valid() || seen[m.SourceKey] || len(m.Audience) == 0 {
			return ErrInvalid
		}
		seen[m.SourceKey] = true
		if err := validateAudience(m.Audience); err != nil {
			return err
		}
	}
	return nil
}

// PublicationSubjects supplies the bounded set of identity dependencies to Fabric.
func (v Visibility) PublicationSubjects() ([]string, error) {
	if err := v.validate(); err != nil {
		return nil, err
	}
	var subjects []string
	seen := map[string]bool{}
	add := func(audience []string) {
		for _, name := range audience {
			id := NormalizeResourceDOI(name)
			if !seen[id] {
				subjects = append(subjects, id)
				seen[id] = true
			}
		}
	}
	add(v.Audience)
	for _, mapping := range v.SourceMappings {
		add(mapping.Audience)
	}
	return subjects, nil
}

func publishedSourceMappings(s *State, draft Resource, visibility []SourceDisclosure) ([]SourceDisclosure, error) {
	var mappings []SourceDisclosure
	for _, m := range visibility {
		if !slices.Contains(draft.ConfirmedSources, m.SourceKey) {
			return nil, ErrScopeDenied
		}
		audience, err := registeredAudience(s, m.Audience)
		if err != nil {
			return nil, err
		}
		mappings = append(mappings, SourceDisclosure{SourceKey: m.SourceKey, Audience: audience})
	}
	return mappings, nil
}

// ResourceSourceKeys indexes the union needed by draft and published readers.
func ResourceSourceKeys(r *Resource) map[SourceKey]struct{} {
	keys := map[SourceKey]struct{}{}
	if r == nil {
		return keys
	}
	for _, k := range r.ConfirmedSources {
		keys[k] = struct{}{}
	}
	if r.Publication != nil {
		for _, m := range r.Publication.Sources {
			keys[m.SourceKey] = struct{}{}
		}
	}
	return keys
}

type SourceCandidate struct {
	DataDOI      string `json:"Data_DOI"`
	SourceSystem string `json:"Source_System"`
}

type SourceResolution struct {
	*ResourceResolution
	Candidates []SourceCandidate `json:"Candidates,omitempty"`
}

// ResolveSource filters mapping access and object access before choosing a response.
// A nil lookup uses the file store's consistent snapshot.
func ResolveSource(s State, r Request, now int64, lookup func(SourceKey) ([]DataIdentifier, error)) (SourceResolution, error) {
	key := r.Parameters.Source
	if r.Operation != ResourceResolveSource || key == nil || !key.valid() || r.Parameters.DataID != "" || !ValidDIPRequestID(r.RequestID) {
		return SourceResolution{}, ErrInvalid
	}
	actor, err := resourceReader(s, r, now)
	if err != nil {
		return SourceResolution{}, err
	}
	if actor == "" {
		return SourceResolution{}, ErrNotFound
	}
	views := map[string]ResourceResolution{}
	consider := func(d DataIdentifier) {
		if !sourceVisible(d, actor, *key) {
			return
		}
		if view, err := resourceView(d, actor); err == nil {
			views[d.ID] = view
		}
	}
	if lookup == nil {
		for _, d := range s.Data {
			consider(d)
		}
	} else {
		objects, err := lookup(*key)
		if err != nil {
			return SourceResolution{}, err
		}
		for _, d := range objects {
			consider(d)
		}
	}
	switch len(views) {
	case 0:
		return SourceResolution{}, ErrNotFound
	case 1:
		for _, view := range views {
			return SourceResolution{ResourceResolution: &view}, nil
		}
	}
	candidates := make([]SourceCandidate, 0, len(views))
	for doi := range views {
		candidates = append(candidates, SourceCandidate{DataDOI: doi, SourceSystem: key.SourceSystem})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].DataDOI < candidates[j].DataDOI })
	return SourceResolution{Candidates: candidates}, nil
}

func sourceVisible(d DataIdentifier, actor string, key SourceKey) bool {
	r := d.Resource
	if r == nil {
		return false
	}
	if d.OwnerID == actor {
		return slices.Contains(r.ConfirmedSources, key)
	}
	if p := r.Publication; p != nil {
		for _, m := range p.Sources {
			if m.SourceKey == key && slices.Contains(m.Audience, actor) {
				return true
			}
		}
	}
	return false
}
