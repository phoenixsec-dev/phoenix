package passkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"
)

// A software authenticator for tests: it builds the same bytes a phone
// sends, with a key the test holds, so each check can be broken on purpose.

const testOrigin = "https://phoenix.example.com"

var testRP = RP{ID: "phoenix.example.com", Origin: testOrigin}

// cborEnc writes the few CBOR shapes the tests need.
type cborEnc []byte

func (e cborEnc) head(major byte, n uint64) cborEnc {
	switch {
	case n < 24:
		return append(e, major<<5|byte(n))
	case n < 256:
		return append(e, major<<5|24, byte(n))
	case n < 65536:
		return append(e, major<<5|25, byte(n>>8), byte(n))
	}
	return append(e, major<<5|26, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}

func (e cborEnc) int(v int64) cborEnc {
	if v >= 0 {
		return e.head(0, uint64(v))
	}
	return e.head(1, uint64(-1-v))
}
func (e cborEnc) bytes(b []byte) cborEnc { return append(e.head(2, uint64(len(b))), b...) }
func (e cborEnc) text(s string) cborEnc  { return append(e.head(3, uint64(len(s))), s...) }

type fakeKey struct {
	alg  int
	ec   *ecdsa.PrivateKey
	rsa  *rsa.PrivateKey
	cose []byte
}

func newFakeKey(t *testing.T, alg int) *fakeKey {
	t.Helper()
	k := &fakeKey{alg: alg}
	switch alg {
	case AlgES256:
		k.ec, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		x, y := make([]byte, 32), make([]byte, 32)
		k.ec.X.FillBytes(x)
		k.ec.Y.FillBytes(y)
		k.cose = cborEnc{}.head(5, 5).int(1).int(2).int(3).int(AlgES256).int(-1).int(1).int(-2).bytes(x).int(-3).bytes(y)
	case AlgRS256:
		k.rsa, _ = rsa.GenerateKey(rand.Reader, 2048)
		e := big.NewInt(int64(k.rsa.E)).Bytes()
		k.cose = cborEnc{}.head(5, 4).int(1).int(3).int(3).int(AlgRS256).int(-1).bytes(k.rsa.N.Bytes()).int(-2).bytes(e)
	}
	return k
}

func (k *fakeKey) sign(data []byte) []byte {
	h := sha256.Sum256(data)
	switch k.alg {
	case AlgES256:
		s, _ := ecdsa.SignASN1(rand.Reader, k.ec, h[:])
		return s
	}
	s, _ := rsa.SignPKCS1v15(rand.Reader, k.rsa, crypto.SHA256, h[:])
	return s
}

func clientJSON(typ string, challenge []byte, origin string) []byte {
	b, _ := json.Marshal(map[string]any{
		"type": typ, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": origin, "crossOrigin": false,
	})
	return b
}

func authDataFor(rpID string, flags byte, count uint32, attested []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	b := append(h[:], flags, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(b[33:], count)
	return append(b, attested...)
}

var testCredID = []byte("credential-id-0123456789")

func attestedData(k *fakeKey) []byte {
	b := make([]byte, 16) // AAGUID: zeros
	b = binary.BigEndian.AppendUint16(b, uint16(len(testCredID)))
	return append(append(b, testCredID...), k.cose...)
}

func attestationObject(ad []byte) []byte {
	return cborEnc{}.head(5, 3).text("fmt").text("none").text("attStmt").head(5, 0).text("authData").bytes(ad)
}

// register runs a good registration and returns the stored credential.
func register(t *testing.T, k *fakeKey) *Credential {
	t.Helper()
	ch := []byte("registration-challenge-32-bytes!")
	ad := authDataFor(testRP.ID, flagUP|flagUV|flagAT, 0, attestedData(k))
	c, err := testRP.VerifyRegistration(ch, clientJSON("webauthn.create", ch, testOrigin), attestationObject(ad))
	if err != nil {
		t.Fatalf("registration: %v", err)
	}
	return c
}

// assertion builds a sign-in answer, signed by k.
func assertion(k *fakeKey, challenge []byte, origin, rpID string, flags byte, count uint32) Assertion {
	cd := clientJSON("webauthn.get", challenge, origin)
	ad := authDataFor(rpID, flags, count, nil)
	h := sha256.Sum256(cd)
	return Assertion{CredentialID: testCredID, ClientDataJSON: cd, AuthenticatorData: ad,
		Signature: k.sign(append(append([]byte(nil), ad...), h[:]...))}
}

func TestRegisterAndSignInEachAlgorithm(t *testing.T) {
	for _, alg := range Algs {
		k := newFakeKey(t, alg)
		c := register(t, k)
		if c.Alg != alg || string(c.ID) != string(testCredID) {
			t.Fatalf("alg %d: stored %+v", alg, c)
		}
		ch := []byte("sign-in-challenge")
		u, err := testRP.VerifyAssertion(ch, *c, assertion(k, ch, testOrigin, testRP.ID, flagUP|flagUV, 1))
		if err != nil || u.SignCount != 1 {
			t.Fatalf("alg %d: sign-in: %+v %v", alg, u, err)
		}
	}
}

func TestSignInRefusals(t *testing.T) {
	k := newFakeKey(t, AlgES256)
	c := register(t, k)
	ch := []byte("sign-in-challenge")
	good := func() Assertion { return assertion(k, ch, testOrigin, testRP.ID, flagUP|flagUV, 5) }

	badSig := good()
	badSig.Signature[len(badSig.Signature)-1] ^= 1
	otherKey := assertion(newFakeKey(t, AlgES256), ch, testOrigin, testRP.ID, flagUP|flagUV, 5)
	// The page changed after signing: the signature no longer covers it.
	changedData := good()
	changedData.ClientDataJSON = clientJSON("webauthn.get", ch, testOrigin+" ")
	noUV := assertion(k, ch, testOrigin, testRP.ID, flagUP, 5)
	noUP := assertion(k, ch, testOrigin, testRP.ID, flagUV, 5)
	wrongID := good()
	wrongID.CredentialID = []byte("another")
	extra := good()
	extra.AuthenticatorData = append(extra.AuthenticatorData, 0)

	backwards := *c
	backwards.SignCount = 9

	for name, tc := range map[string]struct {
		challenge []byte
		cred      Credential
		a         Assertion
		want      error
	}{
		"bad signature":          {ch, *c, badSig, ErrSignature},
		"another key":            {ch, *c, otherKey, ErrSignature},
		"data changed":           {ch, *c, changedData, ErrOrigin},
		"wrong origin":           {ch, *c, assertion(k, ch, "https://evil.example.com", testRP.ID, flagUP|flagUV, 5), ErrOrigin},
		"http origin":            {ch, *c, assertion(k, ch, "http://phoenix.example.com", testRP.ID, flagUP|flagUV, 5), ErrOrigin},
		"other site's key":       {ch, *c, assertion(k, ch, testOrigin, "evil.example.com", flagUP|flagUV, 5), ErrRPID},
		"wrong challenge":        {[]byte("another-challenge"), *c, good(), ErrChallenge},
		"no challenge":           {nil, *c, good(), ErrChallenge},
		"no fingerprint":         {ch, *c, noUV, ErrNoUser},
		"nobody present":         {ch, *c, noUP, ErrNoUser},
		"counter went backwards": {ch, backwards, good(), ErrCounter},
		"wrong credential":       {ch, *c, wrongID, ErrMalformed},
		"trailing bytes":         {ch, *c, extra, ErrMalformed},
	} {
		if _, err := testRP.VerifyAssertion(tc.challenge, tc.cred, tc.a); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
}

func TestCounterSameValueRefused(t *testing.T) {
	k := newFakeKey(t, AlgES256)
	c := register(t, k)
	c.SignCount = 5
	ch := []byte("c")
	if _, err := testRP.VerifyAssertion(ch, *c, assertion(k, ch, testOrigin, testRP.ID, flagUP|flagUV, 5)); !errors.Is(err, ErrCounter) {
		t.Fatalf("same counter: %v", err)
	}
	// Synced passkeys always send 0: allowed while the stored count is 0 too.
	c.SignCount = 0
	if _, err := testRP.VerifyAssertion(ch, *c, assertion(k, ch, testOrigin, testRP.ID, flagUP|flagUV, 0)); err != nil {
		t.Fatalf("zero counter: %v", err)
	}
}

func TestRegistrationRefusals(t *testing.T) {
	k := newFakeKey(t, AlgES256)
	ch := []byte("registration-challenge")
	ad := authDataFor(testRP.ID, flagUP|flagUV|flagAT, 0, attestedData(k))
	cd := clientJSON("webauthn.create", ch, testOrigin)
	for name, tc := range map[string]struct {
		cd, ao []byte
		want   error
	}{
		"sign-in type":   {clientJSON("webauthn.get", ch, testOrigin), attestationObject(ad), ErrMalformed},
		"wrong origin":   {clientJSON("webauthn.create", ch, "https://evil.example.com"), attestationObject(ad), ErrOrigin},
		"other site":     {cd, attestationObject(authDataFor("evil.example.com", flagUP|flagUV|flagAT, 0, attestedData(k))), ErrRPID},
		"no fingerprint": {cd, attestationObject(authDataFor(testRP.ID, flagUP|flagAT, 0, attestedData(k))), ErrNoUser},
		"no key":         {cd, attestationObject(authDataFor(testRP.ID, flagUP|flagUV, 0, nil)), ErrMalformed},
		"trailing":       {cd, append(attestationObject(ad), 0), ErrMalformed},
	} {
		if _, err := testRP.VerifyRegistration(ch, tc.cd, tc.ao); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
}

func TestCOSEKeyRefusals(t *testing.T) {
	x := make([]byte, 32)
	for name, key := range map[string][]byte{
		"point not on curve": cborEnc{}.head(5, 5).int(1).int(2).int(3).int(AlgES256).int(-1).int(1).int(-2).bytes(x).int(-3).bytes(x),
		"wrong curve":        cborEnc{}.head(5, 5).int(1).int(2).int(3).int(AlgES256).int(-1).int(2).int(-2).bytes(x).int(-3).bytes(x),
		"unknown alg":        cborEnc{}.head(5, 2).int(1).int(2).int(3).int(-36),
		"weak RSA":           cborEnc{}.head(5, 4).int(1).int(3).int(3).int(AlgRS256).int(-1).bytes(make([]byte, 128)).int(-2).bytes([]byte{1, 0, 1}),
		"not a map":          cborEnc{}.int(1),
	} {
		if _, _, err := parseCOSEKey(key); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCBORRefusals(t *testing.T) {
	deep := cborEnc{}
	for i := 0; i < maxDepth+2; i++ {
		deep = deep.head(4, 1)
	}
	deep = deep.int(0)
	for name, b := range map[string][]byte{
		"empty":              {},
		"string past end":    cborEnc{}.head(2, 100),
		"huge length":        {0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"indefinite":         {0x5f},
		"float":              {0xfb, 0, 0, 0, 0, 0, 0, 0, 0},
		"tag":                {0xc0, 0x00},
		"too deep":           deep,
		"repeated key":       cborEnc{}.head(5, 2).int(1).int(1).int(1).int(2),
		"array key":          cborEnc{}.head(5, 1).head(4, 0).int(1),
		"integer too large":  {0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"too many entries":   cborEnc{}.head(4, maxItems+1),
		"truncated argument": {0x19, 0x01},
	} {
		if _, _, err := decodeCBOR(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestChallengesOneUse(t *testing.T) {
	c := NewChallenges()
	ch := c.New("show:login1:app/key")
	if c.Take(ch, "show:login1:app/other") {
		t.Fatal("taken for another purpose")
	}
	// The wrong try burned it.
	if c.Take(ch, "show:login1:app/key") {
		t.Fatal("taken after a wrong try")
	}
	ch = c.New("p")
	if !c.Take(ch, "p") {
		t.Fatal("not taken")
	}
	if c.Take(ch, "p") {
		t.Fatal("replayed challenge taken twice")
	}
	ch = c.New("p")
	c.now = func() time.Time { return time.Now().Add(ChallengeTTL) }
	if c.Take(ch, "p") {
		t.Fatal("expired challenge taken")
	}
}

// recorded is a registration and two sign-ins Chromium's virtual
// authenticator really sent, so the checks are tested on browser bytes too.
type recorded struct {
	RPID         string              `json:"rp_id"`
	Origin       string              `json:"origin"`
	Registration map[string]string   `json:"registration"`
	Assertions   []map[string]string `json:"assertions"`
}

func loadRecorded(t *testing.T) (recorded, RP) {
	t.Helper()
	data, err := os.ReadFile("testdata/chrome-virtual-authenticator.json")
	if err != nil {
		t.Fatal(err)
	}
	var rec recorded
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	return rec, RP{ID: rec.RPID, Origin: rec.Origin}
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// challengeOf reads the challenge the browser signed.
func challengeOf(t *testing.T, cd []byte) []byte {
	var v struct{ Challenge string }
	json.Unmarshal(cd, &v)
	return unb64(t, v.Challenge)
}

func recordedAssertion(t *testing.T, m map[string]string) Assertion {
	return Assertion{CredentialID: unb64(t, m["id"]), ClientDataJSON: unb64(t, m["clientDataJSON"]),
		AuthenticatorData: unb64(t, m["authenticatorData"]), Signature: unb64(t, m["signature"])}
}

func TestRecordedChromeVectors(t *testing.T) {
	rec, rp := loadRecorded(t)
	cd := unb64(t, rec.Registration["clientDataJSON"])
	cred, err := rp.VerifyRegistration(challengeOf(t, cd), cd, unb64(t, rec.Registration["attestationObject"]))
	if err != nil {
		t.Fatalf("registration: %v", err)
	}
	if cred.Alg != AlgES256 {
		t.Fatalf("alg %d", cred.Alg)
	}
	first, second := recordedAssertion(t, rec.Assertions[0]), recordedAssertion(t, rec.Assertions[1])

	// Both sign-ins pass in order, and the counter goes up.
	u1, err := rp.VerifyAssertion(challengeOf(t, first.ClientDataJSON), *cred, first)
	if err != nil {
		t.Fatalf("first sign-in: %v", err)
	}
	n1 := u1.SignCount
	cred.SignCount = n1
	u2, err := rp.VerifyAssertion(challengeOf(t, second.ClientDataJSON), *cred, second)
	n2 := u2.SignCount
	if err != nil || n2 <= n1 {
		t.Fatalf("second sign-in: %d %d %v", n1, n2, err)
	}

	// A copy of the key that is behind: the first answer after the second.
	cred.SignCount = n2
	if _, err := rp.VerifyAssertion(challengeOf(t, first.ClientDataJSON), *cred, first); !errors.Is(err, ErrCounter) {
		t.Errorf("counter backwards: %v", err)
	}
	cred.SignCount = n1

	bad := second
	bad.Signature = append([]byte(nil), second.Signature...)
	bad.Signature[len(bad.Signature)-2] ^= 0x40
	if _, err := rp.VerifyAssertion(challengeOf(t, second.ClientDataJSON), *cred, bad); !errors.Is(err, ErrSignature) {
		t.Errorf("bad signature: %v", err)
	}
	bad = second
	bad.AuthenticatorData = append([]byte(nil), second.AuthenticatorData...)
	bad.AuthenticatorData[36]++ // counter changed after signing
	if _, err := rp.VerifyAssertion(challengeOf(t, second.ClientDataJSON), *cred, bad); !errors.Is(err, ErrSignature) {
		t.Errorf("changed authenticator data: %v", err)
	}
	for name, other := range map[string]RP{
		"https instead of http": {ID: rp.ID, Origin: "https://localhost:19090"},
		"other port":            {ID: rp.ID, Origin: "http://localhost:9090"},
		"other host":            {ID: "phoenix.example.com", Origin: rec.Origin},
	} {
		if _, err := other.VerifyAssertion(challengeOf(t, second.ClientDataJSON), *cred, second); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestRecordedReplay sends the same recorded answer twice through the
// one-use list, as the dashboard does: the second time it is refused.
func TestRecordedReplay(t *testing.T) {
	rec, rp := loadRecorded(t)
	cd := unb64(t, rec.Registration["clientDataJSON"])
	cred, err := rp.VerifyRegistration(challengeOf(t, cd), cd, unb64(t, rec.Registration["attestationObject"]))
	if err != nil {
		t.Fatal(err)
	}
	a := recordedAssertion(t, rec.Assertions[0])
	ch := challengeOf(t, a.ClientDataJSON)
	list := NewChallenges()
	list.waiting[string(ch)] = challenge{purpose: "show", expires: time.Now().Add(time.Minute)}
	tries := 0
	for range 2 {
		if !list.Take(ch, "show") {
			continue
		}
		if _, err := rp.VerifyAssertion(ch, *cred, a); err == nil {
			tries++
		}
	}
	if tries != 1 {
		t.Fatalf("answer accepted %d times, want once", tries)
	}
}

func TestCOSEKeyRefusesExtraLabels(t *testing.T) {
	k := newFakeKey(t, AlgES256)
	// The same key with a "d" (private key, label -4) added: never stored.
	x, y := make([]byte, 32), make([]byte, 32)
	k.ec.X.FillBytes(x)
	k.ec.Y.FillBytes(y)
	withPrivate := cborEnc{}.head(5, 6).int(1).int(2).int(3).int(AlgES256).int(-1).int(1).int(-2).bytes(x).int(-3).bytes(y).int(-4).bytes([]byte("dummy-not-a-key"))
	if _, _, err := parseCOSEKey(withPrivate); err == nil {
		t.Fatal("key with an extra label accepted")
	}
	k.cose = withPrivate
	ch := []byte("c")
	ad := authDataFor(testRP.ID, flagUP|flagUV|flagAT, 0, attestedData(k))
	if _, err := testRP.VerifyRegistration(ch, clientJSON("webauthn.create", ch, testOrigin), attestationObject(ad)); err == nil {
		t.Fatal("registration with a private key part accepted")
	}
}

func TestRSAKeyBounds(t *testing.T) {
	e := []byte{1, 0, 1}
	rsaKey := func(n, e []byte) []byte {
		return cborEnc{}.head(5, 4).int(1).int(3).int(3).int(AlgRS256).int(-1).bytes(n).int(-2).bytes(e)
	}
	even := make([]byte, 256)
	even[0] = 0x80
	huge := make([]byte, 4096/8+1)
	huge[0], huge[len(huge)-1] = 0x80, 1
	odd := make([]byte, 256)
	odd[0], odd[255] = 0x80, 1
	for name, key := range map[string][]byte{
		"even modulus":   rsaKey(even, e),
		"over 4096 bits": rsaKey(huge, e),
		"exponent 1":     rsaKey(odd, []byte{1}),
		"even exponent":  rsaKey(odd, []byte{1, 0, 0}),
		"huge exponent":  rsaKey(odd, []byte{0xff, 0xff, 0xff, 0xff}),
	} {
		if _, _, err := parseCOSEKey(key); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, _, err := parseCOSEKey(rsaKey(odd, e)); err != nil {
		t.Errorf("good shape refused: %v", err)
	}
}

func TestBackupFlags(t *testing.T) {
	k := newFakeKey(t, AlgES256)
	ch := []byte("c")
	ad := authDataFor(testRP.ID, flagUP|flagUV|flagAT|flagBE, 0, attestedData(k))
	c, err := testRP.VerifyRegistration(ch, clientJSON("webauthn.create", ch, testOrigin), attestationObject(ad))
	if err != nil || !c.BackupEligible || c.BackedUp {
		t.Fatalf("eligible, not yet backed up: %+v %v", c, err)
	}
	// Later backed up: reported, so the page can say so.
	u, err := testRP.VerifyAssertion(ch, *c, assertion(k, ch, testOrigin, testRP.ID, flagUP|flagUV|flagBE|flagBS, 0))
	if err != nil || !u.BackedUp {
		t.Fatalf("backed up later: %+v %v", u, err)
	}
	// Eligibility can't change.
	if _, err := testRP.VerifyAssertion(ch, *c, assertion(k, ch, testOrigin, testRP.ID, flagUP|flagUV, 0)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("eligibility dropped: %v", err)
	}
	// Backed up without being eligible is nonsense.
	if _, err := testRP.VerifyAssertion(ch, *c, assertion(k, ch, testOrigin, testRP.ID, flagUP|flagUV|flagBS, 0)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("BS without BE: %v", err)
	}
}

func TestUserHandle(t *testing.T) {
	k := newFakeKey(t, AlgES256)
	c := register(t, k)
	rp := testRP
	rp.UserID = []byte("dashboard-user")
	ch := []byte("c")
	for name, tc := range map[string]struct {
		handle []byte
		ok     bool
	}{"absent": {nil, true}, "matching": {[]byte("dashboard-user"), true}, "another user": {[]byte("someone-else"), false}} {
		a := assertion(k, ch, testOrigin, testRP.ID, flagUP|flagUV, 0)
		a.UserHandle = tc.handle
		if _, err := rp.VerifyAssertion(ch, *c, a); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAttestationObjectShape(t *testing.T) {
	k := newFakeKey(t, AlgES256)
	ch := []byte("c")
	cd := clientJSON("webauthn.create", ch, testOrigin)
	ad := authDataFor(testRP.ID, flagUP|flagUV|flagAT, 0, attestedData(k))
	for name, ao := range map[string][]byte{
		"no attStmt":      cborEnc{}.head(5, 2).text("fmt").text("none").text("authData").bytes(ad),
		"fmt not text":    cborEnc{}.head(5, 3).text("fmt").int(1).text("attStmt").head(5, 0).text("authData").bytes(ad),
		"attStmt not map": cborEnc{}.head(5, 3).text("fmt").text("none").text("attStmt").int(0).text("authData").bytes(ad),
		"extra field":     cborEnc{}.head(5, 4).text("fmt").text("none").text("attStmt").head(5, 0).text("authData").bytes(ad).text("x").int(0),
		"text not UTF-8":  cborEnc{}.head(5, 3).text("fmt").text("\xff").text("attStmt").head(5, 0).text("authData").bytes(ad),
	} {
		if _, err := testRP.VerifyRegistration(ch, cd, ao); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
