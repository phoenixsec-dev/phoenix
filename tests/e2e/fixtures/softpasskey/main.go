// softpasskey is a software passkey for e2e scenario 32: it answers the
// dashboard's passkey prompts the way a phone would, with a throwaway key
// kept in a file between runs. Test use only.
//
//	softpasskey create KEYFILE RPID ORIGIN CHALLENGE  -> {"clientDataJSON":..., "attestationObject":...}
//	softpasskey get KEYFILE CHALLENGE PREFIX           -> the answer's form fields
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"github.com/phoenixsec/phoenix/internal/passkey/passkeytest"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "softpasskey:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: create KEYFILE RPID ORIGIN CHALLENGE | get KEYFILE CHALLENGE PREFIX")
	}
	var k *passkeytest.Key
	var out any
	switch args[0] {
	case "create":
		if len(args) != 5 {
			return fmt.Errorf("create KEYFILE RPID ORIGIN CHALLENGE")
		}
		ch, err := base64.RawURLEncoding.DecodeString(args[4])
		if err != nil {
			return err
		}
		k = passkeytest.New(args[2], args[3], []byte("e2e-softpasskey"))
		cd, ao := k.Create(ch)
		out = map[string]string{"clientDataJSON": cd, "attestationObject": ao}
	case "get":
		if len(args) != 4 {
			return fmt.Errorf("get KEYFILE CHALLENGE PREFIX")
		}
		data, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		if k, err = passkeytest.Import(data); err != nil {
			return err
		}
		ch, err := base64.RawURLEncoding.DecodeString(args[2])
		if err != nil {
			return err
		}
		out = k.Get(ch, args[3])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
	data, err := k.Export()
	if err != nil {
		return err
	}
	if err := os.WriteFile(args[1], data, 0600); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
