package passkey

import "testing"

// The reader sees bytes a stranger's browser sends. Whatever they are, it
// must refuse or parse, never crash. Run longer with:
// go test -fuzz=FuzzAuthData ./internal/passkey
func FuzzAuthData(f *testing.F) {
	k := newFakeKey(&testing.T{}, AlgES256)
	f.Add(authDataFor(testRP.ID, flagUP|flagUV|flagAT, 0, attestedData(k)))
	f.Add(attestationObject(authDataFor(testRP.ID, flagUP|flagUV|flagAT|flagED, 0, append(attestedData(k), 0xa0))))
	f.Fuzz(func(t *testing.T, b []byte) {
		parseAuthData(b)
		decodeCBOR(b)
		parseCOSEKey(b)
		testRP.VerifyRegistration([]byte("c"), clientJSON("webauthn.create", []byte("c"), testOrigin), b)
	})
}
