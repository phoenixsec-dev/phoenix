package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// phoenixRefPattern matches phoenix:// references in any file format.
var phoenixRefPattern = regexp.MustCompile(`phoenix://[a-zA-Z0-9._-]+/[a-zA-Z0-9._/-]+`)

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
	for scanner.Scan() {
		matches := phoenixRefPattern.FindAllString(scanner.Text(), -1)
		for _, m := range matches {
			refs[m] = true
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
	body, _ := json.Marshal(map[string]interface{}{"refs": refList})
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
