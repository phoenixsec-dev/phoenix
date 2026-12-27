package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/phoenixsec/phoenix/internal/ref"
)

// Only send a complete reference. A space in an unquoted value might
// belong to the name or start unrelated (possibly private) config text.
var verifyPath = regexp.MustCompile(`^[a-zA-Z0-9._#%? -]+/[a-zA-Z0-9._/#%? -]+$`)

// A quote can surround the reference itself or a complete --env argument.
var verifyQuote = regexp.MustCompile(`['"](?:[A-Za-z_][A-Za-z0-9_]*=)?$`)

// collectRefs checks every scheme marker, including ones a path regexp would skip.
func collectRefs(line string, refs map[string]bool) bool {
	// JSON permits escaped slashes, even in the scheme itself.
	if strings.Contains(line, `phoenix:\`) || strings.Contains(line, `phoenix:/\`) {
		return false
	}
	for {
		before, rest, found := strings.Cut(line, ref.Scheme)
		if !found {
			return true
		}
		path := rest
		line = ""
		if opening := verifyQuote.FindString(before); opening != "" {
			quote := opening[:1]
			var closed bool
			path, line, closed = strings.Cut(rest, quote)
			// Adjacent text such as "phoenix://app/key"suffix can extend a shell word.
			if !closed || (line != "" && strings.IndexByte(" \t,]};)", line[0]) < 0) {
				return false
			}
		} else if strings.Contains(path, " ") {
			return false
		}
		if !verifyPath.MatchString(path) {
			return false
		}
		refs[ref.Scheme+path] = true
	}
}

func cmdVerify(args []string) error {
	if err := requireAnyAuth(); err != nil {
		return err
	}

	var filePath string
	var dryRun bool

	i := 0
	for i < len(args) {
		switch args[i] {
		case "--dry-run":
			dryRun = true
		default:
			if filePath == "" {
				filePath = args[i]
			}
		}
		i++
	}

	if filePath == "" {
		return fmt.Errorf("usage: phoenix verify <file> [--dry-run]")
	}

	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("opening file: %w", err)
	}
	defer f.Close()

	// Scan file for phoenix:// references
	refs := make(map[string]bool)
	scanner := bufio.NewScanner(f)
	for line := 1; scanner.Scan(); line++ {
		if !collectRefs(scanner.Text(), refs) {
			return fmt.Errorf("line %d: could not check a phoenix:// reference. Quote the whole reference or NAME=phoenix://app/key on one line without escapes. End the line after the quote or follow it with whitespace or one of , ] } ; )", line)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("reading file: %w", err)
	}

	if len(refs) == 0 {
		fmt.Printf("No phoenix:// references found in %s\n", filePath)
		return nil
	}

	// Collect unique refs
	refList := make([]string, 0, len(refs))
	for ref := range refs {
		refList = append(refList, ref)
	}

	// The same seal key exec sends, so verify and exec get the same answer.
	sealKey, err := loadSealKeyForRequest()
	if err != nil {
		return fmt.Errorf("loading seal key: %w", err)
	}

	url := "/v1/resolve"
	if dryRun {
		// Dry-run: use server-side dry_run on POST /v1/resolve to verify
		// ref format, ACL, attestation, and path existence without returning
		// plaintext secret values.
		fmt.Printf("Dry-run: verifying %d references in %s (no secret values returned)\n\n", len(refList), filePath)
		url += "?dry_run=true"
	}
	body, _ := json.Marshal(map[string]interface{}{"refs": refList, "purpose": "verify"}) // no value is shown
	resp, err := apiRequestWithHeaders("POST", url, strings.NewReader(string(body)), sealHeaders(sealKey))
	if err != nil {
		return fmt.Errorf("resolve request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return handleError(resp)
	}

	var result struct {
		Values       map[string]*string   `json:"values"`
		SealedValues map[string]any       `json:"sealed_values"`
		Errors       map[string]string    `json:"errors"`
		ErrorCodes   map[string]refDenial `json:"error_codes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Errorf("decoding response: %w", err)
	}

	var okCount, failCount int
	for _, ref := range refList {
		problem := result.Errors[ref]
		sealed := result.SealedValues[ref]
		switch {
		case problem != "":
			problem = formatRefError(ref, problem, result.ErrorCodes)
		case sealKey != nil && !dryRun && sealed != nil: // a dry run is never sealed
			// Opening proves the reference the envelope says it is for.
			if env, _ := sealed.(map[string]any); env["ref"] != ref {
				problem = "sealed envelope is for another reference"
			} else if _, err := decryptSealedValue(sealed, sealKey); err != nil {
				problem = err.Error()
			}
		case sealKey != nil && !dryRun, result.Values[ref] == nil:
			problem = "no value returned by server"
		}
		if problem != "" {
			// A rule hint adds lines; they follow the bracket, so a command
			// on one of them copies whole.
			first, rest, _ := strings.Cut(problem, "\n")
			fmt.Printf("%-50s FAIL (%s)\n", displayRef(ref), first)
			if rest != "" {
				fmt.Println(rest)
			}
			failCount++
		} else {
			fmt.Printf("%-50s OK\n", ref)
			okCount++
		}
	}

	fmt.Printf("\n%d refs found, %d OK, %d FAIL\n", len(refList), okCount, failCount)

	if failCount > 0 {
		// Return an error to trigger exit code 1
		return fmt.Errorf("%d reference(s) failed verification", failCount)
	}
	return nil
}
