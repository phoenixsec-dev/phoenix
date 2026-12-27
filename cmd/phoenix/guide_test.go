package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// What agents are taught (the skill and the snippet) names only commands,
// options and denial codes that exist, and stays short.
func TestAgentGuideMatchesTheCLI(t *testing.T) {
	skill := readDoc(t, "../../phoenix-skill/SKILL.md")
	if n := strings.Count(skill, "\n"); n > 140 {
		t.Errorf("the skill is %d lines; keep it near 120", n)
	}
	_, rest, _ := strings.Cut(readDoc(t, "../../docs/agents.md"), "<!-- snippet -->\n```markdown\n")
	snippet, _, ok := strings.Cut(rest, "```")
	if n := strings.Count(snippet, "\n"); !ok || n > 6 {
		t.Errorf("the snippet in docs/agents.md is missing or longer than 6 lines (%d)", n)
	}

	// Commands are what is in code: a line of a block, or between backticks.
	text := strings.ReplaceAll(skill+snippet, " \\\n", " ")
	var code []string
	blocks := strings.Split(text, "```")
	for i, part := range blocks {
		if i%2 == 1 {
			code = append(code, strings.Split(part, "\n")...)
			continue
		}
		for j, span := range strings.Split(strings.ReplaceAll(part, "\n", " "), "`") {
			if j%2 == 1 {
				code = append(code, span)
			}
		}
	}
	options := regexp.MustCompile(`(?:^| )(--?[a-z][a-z-]*)`)
	secretInArgs := regexp.MustCompile(`curl [^|]*-H "[^"]*\$[A-Z]`)
	taught := map[string]bool{"--password-stdin": true} // another program's
	for _, name := range []string{"exec", "request", "generate", "ssh"} {
		for o := range cmdSpecs[name].opts {
			taught[o] = true
		}
	}
	seen := 0
	for _, c := range code {
		if secretInArgs.MatchString(c) && !strings.Contains(c, `"... `) { // the bad example
			t.Errorf("puts a secret in a program's arguments: %s", c)
		}
		if strings.HasPrefix(c, "--") { // an option named on its own
			for _, o := range options.FindAllStringSubmatch(c, -1) {
				if !taught[o[1]] {
					t.Errorf("no such option: %s", c)
				}
			}
			continue
		}
		_, c, ok := strings.Cut(" "+c, " phoenix ")
		words := strings.Fields(c)
		if !ok || len(words) == 0 {
			continue
		}
		seen++
		spec, ok := cmdSpecs[words[0]]
		if len(words) > 1 {
			if sub, isSub := cmdSpecs[words[0]+" "+words[1]]; isSub {
				spec, ok = sub, true
			}
		}
		if !ok {
			t.Errorf("no such command: phoenix %s", c)
		}
		own, _, _ := strings.Cut(c, " -- ")
		own, _, _ = strings.Cut(own, " #")
		for _, o := range options.FindAllStringSubmatch(own, -1) {
			if _, ok := spec.opts[o[1]]; !ok && o[1] != "--help" {
				t.Errorf("no such option %s in: phoenix %s", o[1], c)
			}
		}
	}
	if seen < 15 {
		t.Errorf("only %d commands found in the guide", seen)
	}
	_, refusals, ok := strings.Cut(skill, "## What a refusal means")
	codes := regexp.MustCompile("`([A-Z]+(?:_[A-Z]+)+)`").FindAllStringSubmatch(refusals, -1)
	if !ok || len(codes) == 0 {
		t.Error("the skill has no list of refusals")
	}
	for _, code := range codes {
		if !knownDenialCodes[code[1]] {
			t.Errorf("no such denial code: %s", code[1])
		}
	}
}

// readDoc reads a file of the repo as text.
func readDoc(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestInstalledGuide checks the offline copy against the file in the archive.
func TestInstalledGuide(t *testing.T) {
	t.Setenv("PHOENIX_TOKEN", "")
	code, out, stderr := runMain(t, "skill")
	if code != -1 || stderr != "" || out != readDoc(t, "../../phoenix-skill/SKILL.md") {
		t.Fatal("phoenix skill did not print just the matching guide")
	}
}
