package resource

import (
	"bytes"
	"encoding/json"
	"io"
	"unicode/utf8"

	"github.com/han-ry19/DIS-reconstruct/internal/domain"
)

const maxObjectBytes = 1 << 20

// ProjectJSON selects whole top-level values by exact name. Unsupported object
// layouts and unknown selections are rejected before any bytes leave the service.
func ProjectJSON(raw []byte, fields []string) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, domain.ErrDeliveryDenied
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, domain.ErrDeliveryDenied
	}
	source := make(map[string]json.RawMessage)
	for dec.More() {
		tok, err := dec.Token()
		field, ok := tok.(string)
		if err != nil || !ok || source[field] != nil {
			return nil, domain.ErrDeliveryDenied
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, domain.ErrDeliveryDenied
		}
		source[field] = value
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || dec.Decode(new(any)) != io.EOF {
		return nil, domain.ErrDeliveryDenied
	}
	if len(fields) == 0 {
		return json.Marshal(source)
	}
	visible := make(map[string]json.RawMessage, len(fields))
	for _, field := range fields {
		value, ok := source[field]
		if !ok {
			return nil, domain.ErrDeliveryDenied
		}
		visible[field] = value
	}
	return json.Marshal(visible)
}
