package audit

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/phoenixsec/phoenix/internal/fsutil"
)

// secretActions are the allowed actions that only happen to a secret that is
// there. "read" is from before v0.11; list and session lines prove nothing.
var secretActions = []string{"write", "read_value", "resolve", "dry-resolve", "describe", "delete", "read"}

// isSecretLine reports whether line is about a secret that was there.
func isSecretLine(line []byte) bool {
	var e struct{ Action, Status string }
	return bytes.Contains(line, []byte("allowed")) && json.Unmarshal(line, &e) == nil &&
		e.Status == "allowed" && slices.Contains(secretActions, e.Action)
}

// isMachineLine reports whether line is about a change to the machine records
// that was made, or a request through a machine's socket, allowed or not: those
// alone are attested. Both are looked for as text first: most logs have none.
func isMachineLine(line []byte) bool {
	var e struct {
		Action, Status string
		Attested       bool
	}
	if !bytes.Contains(line, []byte(`"machine.`)) && !bytes.Contains(line, []byte(`"attested":true`)) {
		return false
	}
	return json.Unmarshal(line, &e) == nil && (e.Attested || e.Status == "allowed" && strings.HasPrefix(e.Action, "machine."))
}

// MentionsMachines is MentionsSecrets for the machine records: machines added,
// enrolled, changed or removed, and requests through their sockets.
func MentionsMachines(path string) (bool, error) { return mentions(path, isMachineLine) }

// MentionsSecrets reports whether the log at path, or any archive of it, has a
// line about a secret that was there: written, handed over, changed or deleted.
// No log means no. A log that is not a file, such as /dev/stdout, keeps no lines.
// It reads everything in the worst case, so it is for a start that found no store.
func MentionsSecrets(path string) (bool, error) { return mentions(path, isSecretLine) }

// mentions reports whether the log at path, or an archive of it, has a line that
// match takes.
func mentions(path string, match func(line []byte) bool) (bool, error) {
	path = fsutil.RealPath(path) // archives are next to the real file
	fi, err := os.Stat(path)
	if err == nil && !fi.Mode().IsRegular() {
		return false, nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	var files []archive
	if err == nil {
		files = append(files, archive{path: path})
	}
	arcs, err := archives(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	slices.Reverse(arcs) // newest first: most likely to answer at once
	var unread error
	for _, a := range append(files, arcs...) {
		found, err := fileMentions(a, match)
		if found {
			return true, nil
		}
		if err != nil {
			unread = errors.Join(unread, fmt.Errorf("%s: %w", a.path, err))
		}
	}
	return false, unread
}

// fileMentions is mentions for one file.
func fileMentions(a archive, match func(line []byte) bool) (bool, error) {
	f, err := os.Open(a.path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	var r io.Reader = f
	if a.compressed {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return false, err
		}
		r = zr
	}
	br := bufio.NewReaderSize(r, chunkSize)
	for {
		line, err := br.ReadBytes('\n')
		if match(line) {
			return true, nil
		}
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
}
