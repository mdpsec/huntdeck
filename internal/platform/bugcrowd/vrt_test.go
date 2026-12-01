package bugcrowd

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestVRTPriority(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("testdata", "vrt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vrt vrtTaxonomy
	if err := json.Unmarshal(b, &vrt); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		lineage string
		want    int // 0: not known
	}{
		{"Broken Authentication and Session Management > Weak Login Function > Over HTTP", 3},
		{"  broken authentication and session management >  Weak Login Function > over http ", 3},
		{"Broken Authentication and Session Management > Authentication Bypass", 1},
		{"Broken Authentication and Session Management > Weak Login Function > Other", 0}, // varies
		{"Broken Authentication and Session Management > Weak Login Function", 0},         // no priority of its own
		{"Broken Authentication and Session Management", 0},
		{"Broken Authentication and Session Management > Weak Login Function > Over HTTPS", 0},
		{"Over HTTP", 0},
		{"Other", 0},
		{"", 0},
	} {
		got, ok := vrt.priority(tt.lineage)
		if got != tt.want || ok != (tt.want != 0) {
			t.Errorf("%q: %d %v, want %d", tt.lineage, got, ok, tt.want)
		}
	}
}

// The submitted severity comes from the VRT only while the report's VRT is
// the one submitted: the whole feed read and no VRT change in it. The VRT
// is read once a run, only when a report needs it; when it can't be read,
// the reports go on without it.
func TestSubmittedFromVRT(t *testing.T) {
	t.Parallel()
	const (
		created  = `{"key": "submission.created", "created_at": "2026-03-10T10:00:00.000Z", "params": {}}`
		setP2    = `{"key": "submission.priority_set", "created_at": "2026-03-10T15:00:00.000Z", "created_by_staff": true, "params": {"priority": 2}}`
		vrtP1    = `{"key": "submission.vrt_updated", "created_at": "2026-03-10T14:00:00.000Z", "created_by_staff": true, "params": {"priority": 1}}`
		vrtNoP   = `{"key": "submission.vrt_updated", "created_at": "2026-03-10T14:00:00.000Z", "created_by_staff": true, "params": {}}`
		overHTTP = "Broken Authentication and Session Management > Weak Login Function > Over HTTP"
	)
	for _, tt := range []struct {
		name     string
		feed     []string // the activities, newest first
		lineage  string
		vrtFails bool
		want     string
		vrtReads int
		errWant  string
	}{
		{"priority set, VRT as submitted", []string{setP2, created}, overHTTP, false, platform.SeverityMedium, 1, ""},
		{"VRT changed by triage", []string{setP2, vrtP1, created}, overHTTP, false, "", 0, ""},
		{"VRT changed without a priority", []string{setP2, vrtNoP, created}, overHTTP, false, "", 0, ""},
		{"feed doesn't reach the start", []string{setP2}, overHTTP, false, "", 0, ""},
		{"no lineage", []string{setP2, created}, "", false, "", 0, ""},
		{"lineage not in the VRT", []string{setP2, created}, "Something Else > Entirely", false, "", 1, ""},
		{"VRT entry whose priority varies", []string{setP2, created},
			"Broken Authentication and Session Management > Weak Login Function > Other", false, "", 1, ""},
		{"VRT unreadable", []string{setP2, created}, overHTTP, true, "", 2, "read the VRT"}, // once, retried once by the client
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t)
			f.extra = func(w http.ResponseWriter, r *http.Request) bool {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/acme/submissions/r3/activities":
					_, _ = w.Write([]byte(`{"activities": [` + strings.Join(tt.feed, ",") + `]}`))
				case "/submissions/aaaaaaaa-0000-4000-8000-000000000003":
					b, _ := json.Marshal(map[string]any{"submissionHeader": map[string]any{}, "submissionData": map[string]any{
						"activityFeedUrl": "/acme/submissions/r3/activities", "submissionDetailProps": map[string]any{
							"submission": map[string]any{"vrt_lineage": tt.lineage}}}})
					_, _ = w.Write(b)
				case vrtPath:
					if !tt.vrtFails {
						return false
					}
					w.WriteHeader(http.StatusInternalServerError)
				default:
					return false
				}
				return true
			}
			got, complete, err := fetchReports(t, f.client(t, Options{Session: goodSession}), nil, 10)
			if !complete || len(got) != 3 {
				t.Fatalf("complete=%v reports=%d err=%v", complete, len(got), err)
			}
			r, dup := got[0], got[1]
			if !r.Detailed || !r.SeverityChanged || r.SubmittedSeverity != tt.want {
				t.Errorf("detailed %v changed %v submitted %q, want %q", r.Detailed, r.SeverityChanged, r.SubmittedSeverity, tt.want)
			}
			if !dup.Detailed || dup.SubmittedSeverity != platform.SeverityLow {
				t.Errorf("the other report: detailed %v submitted %q", dup.Detailed, dup.SubmittedSeverity)
			}
			if f.hit(vrtPath) != tt.vrtReads {
				t.Errorf("VRT read %d times, want %d", f.hit(vrtPath), tt.vrtReads)
			}
			if tt.errWant != "" && (err == nil || !strings.Contains(err.Error(), tt.errWant)) {
				t.Errorf("err %v, want %q", err, tt.errWant)
			}
		})
	}
}
