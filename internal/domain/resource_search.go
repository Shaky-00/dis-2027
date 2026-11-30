package domain

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
)

const (
	SearchResources = "resource.search"
	searchPageSize  = 20
)

type ResourceSearchInput struct {
	Range       string            `json:"Search_Range"`
	Description string            `json:"Data_Description,omitempty"`
	Filters     map[string]string `json:"Filters,omitempty"`
	Related     *RelatedResource  `json:"Related_Object,omitempty"`
	Cursor      string            `json:"Cursor,omitempty"`
}

type RelatedResource struct {
	DataDOI string `json:"Data_DOI"`
	Type    string `json:"Relation_Type,omitempty"`
}

type SearchCandidate struct {
	DataDOI    string     `json:"Data_DOI"`
	MatchBasis string     `json:"Match_Basis"`
	Descriptor Descriptor `json:"Descriptor"`
}

type ResourceSearchResult struct {
	Candidates []SearchCandidate `json:"Candidates"`
	NextCursor string            `json:"Next_Cursor,omitempty"`
}

// DiscoverResources searches snapshots using the same published descriptor view as O04.
func DiscoverResources(s State, r Request, now int64, scope string, cursorKey []byte) (ResourceSearchResult, error) {
	in := r.Parameters.Search
	if r.Operation != SearchResources || in == nil || !ValidDIPRequestID(r.RequestID) ||
		in.Range == "" || in.Range != scope || len(in.Description) > 1024 ||
		(strings.TrimSpace(in.Description) == "" && len(in.Filters) == 0 && in.Related == nil) {
		return ResourceSearchResult{}, ErrInvalid
	}
	actor, err := resourceReader(s, r, now)
	if err != nil {
		return ResourceSearchResult{}, err
	}
	if in.Related != nil {
		if !ValidResourceDOI(NormalizeResourceDOI(in.Related.DataDOI)) {
			return ResourceSearchResult{}, ErrInvalid
		}
		return ResourceSearchResult{}, ErrUnsupportedConstraint
	}
	filterFields := make([]string, 0, len(in.Filters))
	for field, value := range in.Filters {
		if field != "Label" && field != "Object_Type" {
			return ResourceSearchResult{}, ErrUnsupportedConstraint
		}
		if !validSource(value) {
			return ResourceSearchResult{}, ErrInvalid
		}
		filterFields = append(filterFields, field)
	}
	sort.Strings(filterFields)
	criteria := *in
	criteria.Cursor = ""
	serialized, _ := json.Marshal(criteria)
	context := actor + "\n" + string(serialized)
	start := ""
	if in.Cursor != "" {
		var encodedMAC string
		var ok bool
		start, encodedMAC, ok = strings.Cut(in.Cursor, "~")
		if !ok || !ValidResourceDOI(start) || len(encodedMAC) != 43 ||
			!hmac.Equal([]byte(encodedMAC), []byte(searchCursorMAC(cursorKey, context, start))) {
			return ResourceSearchResult{}, ErrInvalid
		}
	}
	out := ResourceSearchResult{Candidates: []SearchCandidate{}}
	text := strings.ToLower(strings.TrimSpace(in.Description))
	for id, object := range s.Data {
		if id <= start || !strings.HasSuffix(id, "."+scope) {
			continue
		}
		view, err := publishedResourceView(object, actor)
		if err != nil {
			continue
		}
		basis := matchPublishedResource(view.Descriptor, text, filterFields, in.Filters)
		if basis != "" {
			out.Candidates = append(out.Candidates, SearchCandidate{view.DataDOI, basis, view.Descriptor})
		}
	}
	sort.Slice(out.Candidates, func(i, j int) bool { return out.Candidates[i].DataDOI < out.Candidates[j].DataDOI })
	if len(out.Candidates) > searchPageSize {
		out.Candidates = out.Candidates[:searchPageSize]
		last := out.Candidates[searchPageSize-1].DataDOI
		out.NextCursor = last + "~" + searchCursorMAC(cursorKey, context, last)
	}
	return out, nil
}

func matchPublishedResource(d Descriptor, text string, filterFields []string, filters map[string]string) string {
	parts := make([]string, 0, 2+len(filterFields))
	if text != "" {
		for _, field := range []string{"Label", "Object_Type"} {
			var value string
			if json.Unmarshal(d[field], &value) == nil && strings.Contains(strings.ToLower(value), text) {
				parts = append(parts, "text:"+field)
			}
		}
		if len(parts) == 0 {
			return ""
		}
	}
	for _, field := range filterFields {
		var value string
		if json.Unmarshal(d[field], &value) != nil || value != filters[field] {
			return ""
		}
		parts = append(parts, "attribute:"+field)
	}
	return strings.Join(parts, ", ")
}

func searchCursorMAC(key []byte, context, last string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(context + "\n" + last))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
