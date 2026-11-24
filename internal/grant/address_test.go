package grant

import "testing"

// A grant can be bound to the address its request came from. Asking again from
// another address is therefore another request: answering with the first one
// gave a yes that did not work where it was needed.
func TestSameRequestFromAnotherAddressIsNew(t *testing.T) {
	e := newEnv(t)
	first := e.create("courier", "ns/a")
	in := bearerIn("courier", "ns/a")
	in.SourceIP = "10.0.0.6"
	second, created, err := e.s.Create(in)
	if err != nil || !created || second.ID == first.ID || second.SourceIP != "10.0.0.6" {
		t.Fatalf("created=%v err=%v from %s, want a new request from 10.0.0.6", created, err, second.SourceIP)
	}
	// Each address still gets its own request back.
	for _, want := range []Request{first, second} {
		in.SourceIP = want.SourceIP
		if r, created, err := e.s.Create(in); err != nil || created || r.ID != want.ID {
			t.Errorf("asked again from %s: created=%v err=%v", want.SourceIP, created, err)
		}
	}
	// A yes to the second works from its address only.
	e.approve(second.ID)
	c := bearerCaller("courier")
	if e.s.Match(c, "ns/a", ActionReadValue).Grant != nil {
		t.Error("the grant works from the first address")
	}
	c.SourceIP = "10.0.0.6"
	if e.s.Match(c, "ns/a", ActionReadValue).Grant == nil {
		t.Error("the grant does not work from the address that asked")
	}
}
