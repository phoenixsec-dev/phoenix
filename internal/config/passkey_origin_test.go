package config

import "testing"

// passkey_origin must be an address browsers allow passkeys on; anything
// else stops the server with a reason instead of failing on the phone later.
func TestPasskeyOriginParts(t *testing.T) {
	for origin, want := range map[string][2]string{
		"":                                  {"", ""},
		"https://Phoenix.Example.com":       {"https://phoenix.example.com", "phoenix.example.com"},
		"https://phoenix.example.com:8443/": {"https://phoenix.example.com:8443", "phoenix.example.com"},
		"https://phoenix.example.com:443":   {"https://phoenix.example.com", "phoenix.example.com"}, // browsers drop the default port
		"http://localhost:80":               {"http://localhost", "localhost"},
		"http://localhost:9090":             {"http://localhost:9090", "localhost"},
	} {
		o, h, err := DashboardConfig{PasskeyOrigin: origin}.PasskeyOriginParts()
		if err != nil || o != want[0] || h != want[1] {
			t.Errorf("%q: %q %q %v", origin, o, h, err)
		}
	}
	for _, origin := range []string{
		"https://192.168.1.5", "http://phoenix.example.com", "https://[::1]:9443",
		"https://phoenix.example.com/dashboard", "phoenix.example.com", "ftp://phoenix.example.com",
		"https://user@phoenix.example.com", "https://:8443", "https://phoenix.example.com:0",
		"https://phoenix.example.com:99999", "https://phoenix.example.com:443:8443", "https://phoenix.example.com/?",
		"https://127.1", "https://10.0.1", "https://0x7f000001", "https://10.0.0x1", "https://phöenix.example.com", "https://under_score.example.com",
	} {
		if _, _, err := (DashboardConfig{PasskeyOrigin: origin}).PasskeyOriginParts(); err == nil {
			t.Errorf("%q accepted", origin)
		}
	}
}

// The fallback is on unless the config says false.
func TestPasskeyFallbackDefault(t *testing.T) {
	off := false
	if !(DashboardConfig{}).PasskeyFallbackAllowed() || (DashboardConfig{PasskeyPasswordFallback: &off}).PasskeyFallbackAllowed() {
		t.Error("passkey_password_fallback: default true, false when set false")
	}
}
