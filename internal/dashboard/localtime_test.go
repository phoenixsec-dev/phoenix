package dashboard

import (
	"github.com/phoenixsec/phoenix/internal/grant"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var (
	timeTag      = regexp.MustCompile(`<time\b([^>]*)>([^<]*)</time>`)
	datetimeAttr = regexp.MustCompile(`\bdatetime="([^"]*)"`)
	afterAttr    = regexp.MustCompile(`\bdata-after="([^"]*)"`)
	scriptTag    = regexp.MustCompile(`(?s)<script\b.*?</script>`)
)

// checkTimes fails when a page shows a time localtime.js cannot turn into the
// viewer's zone: a <time> without a valid datetime, or "UTC" outside one.
// It returns how many times the page shows.
func checkTimes(t *testing.T, name, page string) int {
	t.Helper()
	tags := timeTag.FindAllStringSubmatch(page, -1)
	for _, m := range tags {
		dt := datetimeAttr.FindStringSubmatch(m[1])
		if dt == nil || !strings.Contains(m[1], "data-local=") {
			t.Errorf("%s: %s has no datetime or data-local", name, m[0])
			continue
		}
		if _, err := time.Parse(time.RFC3339, dt[1]); err != nil {
			t.Errorf("%s: datetime %q: %v", name, dt[1], err)
		}
		if a := afterAttr.FindStringSubmatch(m[1]); a != nil {
			if _, err := time.Parse(time.RFC3339, a[1]); err != nil {
				t.Errorf("%s: data-after %q: %v", name, a[1], err)
			}
		}
	}
	rest := timeTag.ReplaceAllString(scriptTag.ReplaceAllString(page, ""), "")
	if i := strings.Index(rest, "UTC"); i >= 0 {
		t.Errorf("%s shows UTC outside a <time>: ...%s...", name, rest[max(0, i-80):min(len(rest), i+20)])
	}
	return len(tags)
}

func TestTimeElement(t *testing.T) {
	at := time.Date(2026, 11, 28, 14, 14, 5, 0, time.FixedZone("EST", -5*3600))
	if got := localTime(time.Time{}); got != "-" {
		t.Errorf("zero time = %q", got)
	}
	want := `<time datetime="2026-11-28T19:14:05Z" data-local="">2026-11-28 19:14 UTC</time>`
	if got := string(localTime(at)); got != want {
		t.Errorf("localTime = %s, want %s", got, want)
	}
	if got := string(agoTime(at)); !strings.Contains(got, `data-local="ago"`) {
		t.Errorf("agoTime = %s", got)
	}
	if got := string(laterTime(at.Add(time.Minute), at)); !strings.Contains(got, `data-after="2026-11-28T19:14:05Z"`) {
		t.Errorf("laterTime = %s", got)
	}
}

// Every time on the Requests page, its live parts and the pages with an
// audit or login time is one localtime.js can make local.
func TestPagesWriteLocalizableTimes(t *testing.T) {
	e := newAccessEnv(t)
	waiting := e.request(t, "why", 30*time.Minute, "infra/a")
	once := e.request(t, "why", 30*time.Minute, "infra/b")
	e.answer(t, once.ID, "time", url1("infra/b"))
	denied := e.request(t, "why", 30*time.Minute, "dev/x")
	e.answer(t, denied.ID, "no", url1("dev/x"))
	always := e.request(t, "why", 30*time.Minute, "infra/a")
	e.answer(t, always.ID, "always", url1("infra/a"))

	page := e.get(t, "/dashboard/requests")
	if n := checkTimes(t, "requests", page); n < 6 {
		t.Errorf("requests page shows %d times, want pending, active, always and history", n)
	}
	for _, want := range []string{"asked <time", `data-until="`, ", answered <time", "since <time", "ends <time"} {
		if !strings.Contains(page, want) {
			t.Errorf("requests page has no %q", want)
		}
	}
	_, feed := e.feed(t, "")
	checkTimes(t, "feed sections", string(feed.Sections))
	for _, c := range feed.Waiting {
		checkTimes(t, "feed card", string(c.HTML))
	}
	checkTimes(t, "ended request", e.get(t, "/dashboard/requests/"+denied.ID))

	// An unanswered one, and a card whose token also asked with another key.
	rq, _ := e.gs.GetRequest(waiting.ID)
	rq.Status, rq.DecidedAt, rq.Note = grant.StatusExpired, time.Time{}, ""
	past := string(e.h.fragment("request-past", e.h.pastRow(rq, time.Now())))
	if checkTimes(t, "expired row", past) != 2 || !strings.Contains(past, "nobody answered by <time") {
		t.Errorf("expired row: %s", past)
	}
	rq.Status, rq.OtherKeyIP, rq.OtherKeyAt = grant.StatusPending, "10.0.0.6", time.Now()
	card := string(e.h.fragment("request-card", e.h.card(rq, e.csrf)))
	if checkTimes(t, "card", card) != 3 || !strings.Contains(card, `">until <time`) || !strings.Contains(card, "from 10.0.0.6 <time") {
		t.Errorf("card with another key: %s", card)
	}

	// Permission changes, waiting and answered.
	now := time.Now()
	changes := string(e.h.fragment("request-sections", requestsView{
		Changes:     []changeCard{{ID: "chr_1", Agent: "bot", What: "Change bot's permissions", AskedAt: now, ExpiresAt: now.Add(time.Hour)}},
		PastChanges: []changeRow{{Agent: "bot", Outcome: "No, by me", Badge: "denied", Asked: now, Ended: "answered", When: now}},
	}))
	if checkTimes(t, "changes", changes) != 4 || !strings.Contains(changes, `">until <time`) {
		t.Errorf("changes: %s", changes)
	}

	// Audit, overview and sessions: one row each.
	h, _, _ := testHandlerWithAudit(t)
	path := filepath.Join(t.TempDir(), "audit.log")
	os.WriteFile(path, []byte(`{"ts":"2026-01-02T03:04:05Z","agent":"bot","action":"read_value","path":"p/a","status":"allowed"}`+"\n"), 0600)
	h.deps.AuditPath = path
	cookie := login(t, h)
	for _, p := range []string{"/dashboard/audit", "/dashboard/", "/dashboard/sessions"} {
		req := httptest.NewRequest("GET", p, nil)
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if n := checkTimes(t, p, w.Body.String()); n == 0 {
			t.Errorf("%s shows no time", p)
		}
	}
}

// url1 is the form for an answer to one path.
func url1(path string) url.Values { return url.Values{"path": {path}} }

// The script's own tests (jstest/localtime.test.js) run under node, when this
// machine has it. CI's runner does.
func TestLocalTimeScript(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	if exec.Command(node, "-e", "require('node:test')").Run() != nil {
		t.Skip("this node has no test runner (needs 18 or later)")
	}
	// Run as a plain script (node:test reports and sets the exit code): the
	// --test flag only came in node 18.1.
	out, err := exec.Command(node, filepath.Join("jstest", "localtime.test.js")).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
