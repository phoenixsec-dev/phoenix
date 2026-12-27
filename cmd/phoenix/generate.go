package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
)

// phoenix generate and phoenix_generate: the server makes a secret and stores
// it, so nobody who asks for one holds its value.

const generateUsage = "phoenix generate <path> [--length N] [--chars safe|alnum|symbols|hex] [--overwrite] [-d desc] [--tags t1,t2] [--username name] [--url link]   (stores a random secret; prints its path, never the value)"

// newSecret is the body of POST /v1/generate/<path>, and the arguments of
// phoenix_generate beside the path.
type newSecret struct {
	Length      int       `json:"length,omitempty"`
	Characters  string    `json:"characters,omitempty"`
	Overwrite   bool      `json:"overwrite,omitempty"`
	Description string    `json:"description,omitempty"`
	Tags        *[]string `json:"tags,omitempty"` // empty clears them
	Username    *string   `json:"username,omitempty"`
	URL         *string   `json:"url,omitempty"`
}

// generateSecret has the server make and store a secret. The value never
// reaches this process.
func generateSecret(path string, req newSecret) error {
	body, _ := json.Marshal(req)
	resp, err := writeRequest("POST", "/v1/generate/"+escapeName(path), strings.NewReader(string(body)))
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	switch {
	case resp.StatusCode == http.StatusOK:
		return nil
	case isMissingRoute(resp, data):
		return errors.New("this Phoenix server is too old to generate secrets; update phoenix-server")
	case resp.StatusCode == http.StatusConflict:
		return fmt.Errorf("%s already exists and was left as it is. Choose another path; only if the user wants the old value gone for good: --overwrite (phoenix_generate: overwrite true)", cleanPath(path))
	}
	resp.Body = io.NopCloser(strings.NewReader(string(data)))
	return handleWriteError(resp)
}

// cmdGenerate handles "phoenix generate <path>".
func cmdGenerate(args []string) error {
	if err := requireAuth(); err != nil {
		return err
	}
	var path string
	var req newSecret
	if len(args) > 0 && !isOption("generate", args[0]) {
		path, args = args[0], args[1:]
	}
	for i := 0; i < len(args); i++ {
		if args[i] == "--overwrite" {
			req.Overwrite = true
			continue
		}
		if i+1 >= len(args) || !isOption("generate", args[i]) {
			return errors.New("usage: " + generateUsage)
		}
		name, value := args[i], args[i+1]
		i++
		switch name {
		case "--length":
			if _, err := fmt.Sscanf(value+"\n", "%d\n", &req.Length); err != nil || req.Length < 1 {
				return errors.New("--length must be a whole number of characters")
			}
		case "--chars":
			req.Characters = value
		case "-d", "--description":
			req.Description = value
		case "--tags":
			tags := strings.Split(value, ",")
			req.Tags = &tags
		case "--username":
			req.Username = &value
		case "--url":
			req.URL = &value
		}
	}
	if path == "" {
		return errors.New("usage: " + generateUsage)
	}
	if err := generateSecret(path, req); err != nil {
		return err
	}
	fmt.Fprintln(os.Stdout, path)
	return nil
}

// mcpToolGenerate handles phoenix_generate.
func mcpToolGenerate(args json.RawMessage, logger *log.Logger) (string, bool) {
	var params struct {
		Path string `json:"path"`
		newSecret
	}
	if err := json.Unmarshal(args, &params); err != nil {
		return fmt.Sprintf("Invalid arguments: %v", err), true
	}
	if params.Path == "" {
		return "path is required", true
	}
	if err := generateSecret(params.Path, params.newSecret); err != nil {
		return mcpErr(err)
	}
	logger.Printf("generated %s", params.Path)
	return params.Path, false
}
