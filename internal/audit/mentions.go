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

// MentionsMachines checks the log and its archives for machine changes or
// requests through machine sockets. A missing or non-file log has no history.
func MentionsMachines(path string) (bool, error) {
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
		found, err := fileMentions(a)
		if found {
			return true, nil
		}
		if err != nil {
			unread = errors.Join(unread, fmt.Errorf("%s: %w", a.path, err))
		}
	}
	return false, unread
}

// fileMentions checks one file.
func fileMentions(a archive) (bool, error) {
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
		if isMachineLine(line) {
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
