package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/phoenixsec/phoenix/internal/crypto"
	"github.com/phoenixsec/phoenix/internal/machine"
)

// phoenix machine: the machines that run Phoenix's local service, and which
// identity each of their sockets is. Also taking an agent's token away and
// giving it one.

// machineView is one machine as the server lists it.
type machineView struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Hostname           string   `json:"hostname"`
	Status             string   `json:"status"`
	Fingerprint        string   `json:"fingerprint"`
	PendingFingerprint string   `json:"pending_fingerprint"`
	AddressLock        bool     `json:"address_lock"`
	AllowedAddresses   []string `json:"allowed_addresses"`
	Sockets            []struct {
		Name       string `json:"name"`
		Identity   string `json:"identity"`
		IdentityOK bool   `json:"identity_ok"`
	} `json:"sockets"`
	LastSeen *string `json:"last_seen"`
}

// machineCommands are the subcommands of phoenix machine.
var machineCommands = map[string]func([]string) error{
	"add": cmdMachineAdd, "list": cmdMachineList, "confirm": cmdMachineConfirm, "remove": cmdMachineRemove,
	"addresses": cmdMachineAddresses, "allow": cmdMachineAllow, "disallow": cmdMachineDisallow,
}

// cmdMachine runs one phoenix machine subcommand.
func cmdMachine(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: " + cmdSpecs["machine"].usage)
	}
	run := machineCommands[args[0]]
	if run == nil {
		return fmt.Errorf("unknown machine subcommand: %s\nusage: %s", args[0], cmdSpecs["machine"].usage)
	}
	return run(args[1:])
}

// machineArgs splits what checkArgs already checked into positional arguments
// and options, and requires exactly n of the first (-1: any number).
func machineArgs(key string, args []string, n int) (pos []string, opts map[string]string, err error) {
	opts = map[string]string{}
	for i := 0; i < len(args); i++ {
		takesValue, known := cmdSpecs[key].opts[args[i]]
		switch {
		case !known:
			pos = append(pos, args[i])
		case takesValue && i+1 < len(args):
			i++
			opts[args[i-1]] = args[i]
		default:
			opts[args[i]] = "true"
		}
	}
	if n >= 0 && len(pos) != n {
		return nil, nil, errors.New("usage: " + cmdSpecs[key].usage)
	}
	return pos, opts, requireAuth()
}

// machineURL is the address of one machine, or of something under it.
func machineURL(name string, rest ...string) string {
	u := "/v1/machines/" + url.PathEscape(name)
	for _, r := range rest {
		u += "/" + url.PathEscape(r)
	}
	return u
}

// printMachineWarning shows a warning the server sent with a success.
func printMachineWarning(w string) {
	if w != "" {
		fmt.Fprintf(os.Stderr, "warning: %s\n", cleanServerText(w))
	}
}

// cmdMachineAdd prints a one-time code for a machine to enrol with.
func cmdMachineAdd(args []string) error {
	pos, opts, err := machineArgs("machine add", args, 1)
	if err != nil {
		return err
	}
	var res struct {
		ID, Name, Code, Warning string
		ExpiresIn               int `json:"expires_in"`
	}
	if _, err := apiJSON("POST", "/v1/machines", map[string]any{"name": pos[0], "again": opts["--again"] != ""}, &res); err != nil {
		return err
	}
	printMachineWarning(res.Warning)
	fmt.Printf("machine: %s (%s)\n", cleanServerText(res.Name), cleanServerText(res.ID))
	fmt.Printf("code:    %s   (once, within %d minutes)\n", cleanServerText(res.Code), res.ExpiresIn/60)
	fmt.Println("Next, as root on that machine: phoenix-local enroll --server <https url> --ca <file|system>")
	fmt.Println("Type the code there. Then confirm here what its screen shows: phoenix machine confirm " + pos[0] + " <confirmation string>")
	return nil
}

// cmdMachineList prints every machine and its sockets.
func cmdMachineList(args []string) error {
	if _, _, err := machineArgs("machine list", args, 0); err != nil {
		return err
	}
	var res struct {
		StorageWarning bool          `json:"storage_warning"`
		Machines       []machineView `json:"machines"`
	}
	if _, err := apiJSON("GET", "/v1/machines", nil, &res); err != nil {
		return err
	}
	if res.StorageWarning {
		printMachineWarning("the last change to the machines file was not confirmed by the disk; check this list after any power cut")
	}
	if len(res.Machines) == 0 {
		fmt.Println("No machines.")
	}
	for i, m := range res.Machines {
		if i > 0 {
			fmt.Println()
		}
		printMachine(m)
	}
	return nil
}

// printMachine prints one machine.
func printMachine(m machineView) {
	fmt.Printf("Machine:   %s (%s)\n", cleanServerText(m.Name), cleanServerText(m.ID))
	fmt.Printf("Status:    %s\n", cleanServerText(m.Status))
	fmt.Printf("Hostname:  %s\n", orDash(m.Hostname))
	fp := func(s string) string {
		if s == "" {
			return "-"
		}
		return machine.FormatFingerprint(cleanServerText(s))
	}
	fmt.Printf("Key:       %s\n", fp(m.Fingerprint))
	if m.PendingFingerprint != "" {
		fmt.Printf("New key:   %s (waiting to be confirmed)\n", fp(m.PendingFingerprint))
	}
	addresses := "any"
	if m.AddressLock {
		addresses = "none yet"
		if len(m.AllowedAddresses) > 0 {
			addresses = cleanList(m.AllowedAddresses, ", ")
		}
	}
	fmt.Printf("Addresses: %s\n", addresses)
	seen := "not since the server started"
	if m.LastSeen != nil {
		seen = cleanServerText(*m.LastSeen)
	}
	fmt.Printf("Last seen: %s\n", seen)
	for _, s := range m.Sockets {
		note := ""
		if !s.IdentityOK {
			note = "   (this identity was removed or re-made: run phoenix machine allow again)"
		}
		fmt.Printf("Socket:    %s -> %s%s\n", cleanServerText(s.Name), cleanPath(s.Identity), note)
	}
}

// cmdMachineConfirm confirms an enrolment by the string on the machine's screen.
func cmdMachineConfirm(args []string) error {
	pos, opts, err := machineArgs("machine confirm", args, 2)
	if err != nil {
		return err
	}
	id, fp, ok := machine.SplitConfirmation(pos[1])
	if !ok {
		return errors.New("that is not a confirmation string; it looks like e7c1-90ab-4f2a-91c3-07be and is on the machine's own screen")
	}
	var res struct{ Name, Status, Warning string }
	code, err := apiJSON("POST", machineURL(pos[0], "confirm"), map[string]any{
		"enrolment_id": id, "fingerprint": fp, "accept_address": opts["--new-address"] != "",
	}, &res)
	if err != nil {
		if code == http.StatusConflict && strings.Contains(err.Error(), machine.CodeEnrolAddressNew) {
			return fmt.Errorf("%w\nIf that is right, add --new-address", err)
		}
		return err
	}
	printMachineWarning(res.Warning)
	fmt.Printf("machine %s is %s\n", cleanServerText(res.Name), cleanServerText(res.Status))
	return nil
}

// cmdMachineRemove removes a machine by id, looking the id up if not given, so
// that repeating it can never hit a newer machine of the same name.
func cmdMachineRemove(args []string) error {
	pos, opts, err := machineArgs("machine remove", args, 1)
	if err != nil {
		return err
	}
	name, id := pos[0], opts["--id"]
	if id == "" {
		var list struct{ Machines []machineView }
		if _, err := apiJSON("GET", "/v1/machines", nil, &list); err != nil {
			return err
		}
		for _, m := range list.Machines {
			if m.Name == name {
				id = m.ID
			}
		}
		if id == "" {
			return fmt.Errorf("there is no machine called %q", name)
		}
	}
	if !machine.ValidID(id) {
		return errors.New("a machine id looks like mch_7f2c9d1a0b3e")
	}
	fmt.Printf("removing %s (%s)\n", name, id)
	var res struct{ Warning string }
	if _, err := apiJSON("DELETE", machineURL(name)+"?id="+url.QueryEscape(id), nil, &res); err != nil {
		return fmt.Errorf("%w\nTo try again: phoenix machine remove %s --id %s", err, name, id)
	}
	printMachineWarning(res.Warning)
	fmt.Println("removed; its next request is refused")
	return nil
}

// cmdMachineAddresses sets where a machine's key may be used from.
func cmdMachineAddresses(args []string) error {
	pos, _, err := machineArgs("machine addresses", args, -1)
	if err != nil {
		return err
	}
	if len(pos) < 2 {
		return errors.New("usage: " + cmdSpecs["machine addresses"].usage)
	}
	body := map[string]any{"addresses": pos[1:]}
	if len(pos) == 2 && pos[1] == "any" {
		body = map[string]any{"any": true}
	}
	var res struct {
		machineView
		Warning string
	}
	if _, err := apiJSON("PUT", machineURL(pos[0], "addresses"), body, &res); err != nil {
		return err
	}
	printMachineWarning(res.Warning)
	printMachine(res.machineView)
	return nil
}

// cmdMachineAllow says which identity a machine's socket is.
func cmdMachineAllow(args []string) error {
	pos, opts, err := machineArgs("machine allow", args, 1)
	if err != nil {
		return err
	}
	if opts["--socket"] == "" || opts["--as"] == "" {
		return errors.New("usage: " + cmdSpecs["machine allow"].usage)
	}
	var res struct{ Warning string }
	if _, err := apiJSON("PUT", machineURL(pos[0], "sockets", opts["--socket"]), map[string]any{"identity": opts["--as"]}, &res); err != nil {
		return err
	}
	printMachineWarning(res.Warning)
	fmt.Printf("socket %s on %s is now %s\n", opts["--socket"], pos[0], opts["--as"])
	fmt.Println("The machine makes the socket within 35 seconds. Wait for it in 'phoenix-local status' there before starting what uses it.")
	return nil
}

// cmdMachineDisallow takes a socket's identity away.
func cmdMachineDisallow(args []string) error {
	pos, opts, err := machineArgs("machine disallow", args, 1)
	if err != nil {
		return err
	}
	if opts["--socket"] == "" {
		return errors.New("usage: " + cmdSpecs["machine disallow"].usage)
	}
	var res struct{ Warning string }
	if _, err := apiJSON("DELETE", machineURL(pos[0], "sockets", opts["--socket"]), nil, &res); err != nil {
		return err
	}
	printMachineWarning(res.Warning)
	fmt.Printf("socket %s on %s is off; its next request is refused\n", opts["--socket"], pos[0])
	fmt.Println("The folder is the grant: allowing this name again re-opens it for whatever still has the folder, as the new identity. To retire the name, use a new one next time and remove the old folder as root once nothing uses it.")
	return nil
}

// cmdAgentRemoveToken takes an agent's token away. The identity stays.
func cmdAgentRemoveToken(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: " + cmdSpecs["agent remove-token"].usage)
	}
	if err := requireAuth(); err != nil {
		return err
	}
	var res struct {
		Removed bool
		Always  []string
		Note    string
	}
	if _, err := apiJSON("POST", "/v1/agent-tokens/remove", map[string]any{"name": args[0]}, &res); err != nil {
		return err
	}
	if !res.Removed {
		fmt.Printf("%s has no token; nothing changed\n", args[0])
	} else {
		fmt.Printf("token removed from %s: its sessions, its approvals and any SSH login under them ended\n", args[0])
	}
	fmt.Println("The identity keeps its access list, and a socket mapped to it keeps working.")
	if len(res.Always) > 0 {
		fmt.Printf("That list includes what a human answered with Always: %s\n", cleanList(res.Always, ", "))
	}
	return nil
}

// cmdAgentSetToken gives an agent a token, replacing any it has.
func cmdAgentSetToken(args []string) error {
	stdin, name := false, ""
	for _, a := range args {
		if a == "--token-stdin" {
			stdin = true
		} else if name == "" {
			name = a
		} else {
			name = ""
			break
		}
	}
	if name == "" {
		return errors.New("usage: " + cmdSpecs["agent set-token"].usage)
	}
	if err := requireAuth(); err != nil {
		return err
	}
	tok, err := readNewToken(name, stdin)
	if err != nil {
		return err
	}
	if _, err := apiJSON("POST", "/v1/agent-tokens/set", map[string]any{"name": name, "token": tok}, nil); err != nil {
		return err
	}
	fmt.Printf("token set for %s; any older token and its sessions ended\n", name)
	return nil
}

// readNewToken gets a token without it being on the command line: from stdin,
// or asked for twice at a terminal.
func readNewToken(name string, stdin bool) (string, error) {
	var tok string
	if stdin {
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", fmt.Errorf("reading stdin: %w", err)
		}
		tok = strings.TrimSpace(string(data))
	} else {
		if !crypto.IsTerminal() {
			return "", errors.New("usage: " + cmdSpecs["agent set-token"].usage)
		}
		first, err := crypto.PromptPassphraseAllowEmpty(fmt.Sprintf("Token for %s (input hidden): ", name))
		if err != nil {
			return "", err
		}
		again, err := crypto.PromptPassphraseAllowEmpty("Type it again: ")
		if err != nil {
			return "", err
		}
		if tok = strings.TrimSpace(first); tok != strings.TrimSpace(again) {
			return "", errors.New("the tokens do not match; nothing was changed")
		}
	}
	if tok == "" {
		return "", errors.New("no token given; nothing was changed")
	}
	if strings.ContainsFunc(tok, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", errors.New("the token must be one line of plain characters without spaces; nothing was changed")
	}
	return tok, nil
}
