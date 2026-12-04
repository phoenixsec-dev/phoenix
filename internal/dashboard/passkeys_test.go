package dashboard

import "testing"

// passkey_origin must be an address browsers allow passkeys on; anything
// else stops the server with a reason instead of failing on the phone later.
func TestPasskeyOrigin(t *testing.T) {
	for origin, wantID := range map[string]string{
		"":                                  "",
		"https://Phoenix.Example.com":       "phoenix.example.com",
		"https://phoenix.example.com:8443/": "phoenix.example.com",
		"http://localhost:9090":             "localhost",
	} {
		rp, err := passkeyRP(origin)
		if err != nil || (rp == nil) != (wantID == "") || (rp != nil && rp.ID != wantID) {
			t.Errorf("%q: %+v %v", origin, rp, err)
		}
	}
	for _, origin := range []string{
		"https://192.168.1.5", "http://phoenix.example.com", "https://[::1]:9443",
		"https://phoenix.example.com/dashboard", "phoenix.example.com", "ftp://phoenix.example.com",
		"https://user@phoenix.example.com",
	} {
		if _, err := passkeyRP(origin); err == nil {
			t.Errorf("%q accepted", origin)
		}
	}
}
