package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const dipRequestIDHeader = "DIP-Request-ID"

func dipGETRequestID(r *http.Request) (string, bool) {
	values := r.Header.Values(dipRequestIDHeader)
	if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
		return "", false
	}
	return values[0], true
}

func diagnosticRequestID() string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "diagnostic-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return "diagnostic-" + hex.EncodeToString(id[:])
}

func writeDIPInvalidRequest(w http.ResponseWriter, operation, requestID, detail string) {
	writeDIPProblem(w, http.StatusBadRequest, "invalid_request", operation, requestID, detail)
}

func writeDIPProblem(w http.ResponseWriter, status int, code, operation, requestID, detail string) {
	w.Header().Set(dipRequestIDHeader, requestID)
	writeJSON(w, status, "application/problem+json", map[string]any{
		"status":       status,
		"Error_Code":   code,
		"Operation_ID": operation,
		"Request_ID":   requestID,
		"detail":       detail,
	})
}

func write(w http.ResponseWriter, status int, v any) {
	writeJSON(w, status, "application/json", v)
}
func writeJSON(w http.ResponseWriter, status int, mediaType string, v any) {
	w.Header().Set("Content-Type", mediaType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
