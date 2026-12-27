package api

import (
	"errors"
	"io"
	"net/http"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/store"
)

// generateRequest is the JSON body for POST /v1/generate/<path>.
type generateRequest struct {
	Length      int       `json:"length"`     // 0 = the usual length for the characters
	Characters  string    `json:"characters"` // crypto.GenerateSecret's sets; "" = safe
	Overwrite   bool      `json:"overwrite"`  // replace a secret that is there
	Description string    `json:"description"`
	Tags        *[]string `json:"tags"`
	Username    *string   `json:"username"`
	URL         *string   `json:"url"`
}

// newValue is the body of a write whose value Phoenix makes up.
func newValue(body io.Reader, _ store.WriteMode) (setSecretRequest, store.WriteMode, error) {
	var req generateRequest
	if decodeStrict(body, &req) != nil {
		return setSecretRequest{}, store.WriteNew, errors.New("invalid request body: send any of length, characters, overwrite, description, tags, username, url")
	}
	value, err := crypto.GenerateSecret(req.Length, req.Characters)
	if err != nil {
		return setSecretRequest{}, store.WriteNew, err
	}
	mode := store.WriteNew
	if req.Overwrite {
		mode = store.WriteAny
	}
	set := setSecretRequest{Value: value, Description: req.Description, Username: req.Username, URL: req.URL}
	if req.Tags != nil {
		set.Tags = *req.Tags
	}
	return set, mode, nil
}

// handleGenerate: POST /v1/generate/<path> makes a random value and stores it.
// The answer is a write's and never has the value, so whoever asked does not
// hold it either.
func (s *Server) handleGenerate(w http.ResponseWriter, r *http.Request) {
	s.writeSecret(w, r, newValue, store.WriteNew)
}
