package web

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/syncer"
)

// hiddenNamesEnv is an environment with programs in every state whose
// assets the platform has blacked out since HuntDeck first saw them (their
// names then say "hush") or shows ("plain"), as polls recorded it.
func hiddenNamesEnv(t *testing.T, with ...func(*Deps)) *testEnv {
	t.Helper()
	e := newTestEnv(t, with...)
	ctx := context.Background()
	handles := []string{"paused", "closed", "open-hidden", "reopened", "gone", "paused-plain"}
	entry := func(id, name, note string) platform.ScopeEntry {
		return platform.ScopeEntry{PlatformID: id, InScope: true, AssetType: scope.AssetDomain, Identifier: name, Instruction: note, BountyEligible: true}
	}
	const black = "████████"
	states := map[string]string{}
	poll := func(leave ...string) {
		t.Helper()
		progs := []platform.Program{{Handle: "acme", Name: "Acme Corp", URL: "https://platform.example/acme", State: platform.StateOpen, OffersBounty: true}}
		for _, h := range handles {
			if slices.Contains(leave, h) {
				continue
			}
			state := states[h]
			if state == "" {
				state = platform.StateOpen
			}
			progs = append(progs, platform.Program{Handle: h, Name: "Program " + h, URL: "https://platform.example/" + h, State: state, OffersBounty: true})
		}
		e.fake.SetPrograms(progs...)
		if _, err := e.syncer.Poll(ctx, e.fake, syncer.Options{Mode: syncer.ModeFull, Trigger: "manual", ForceRemovals: true}); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range handles {
		e.fake.SetScope(h, entry("1", "first."+h+".example.com", ""))
	}
	poll()
	// A second asset, with its name in its notes as Bugcrowd's have it, and
	// one more that's removed before anything is hidden.
	for _, h := range handles {
		name := "hush-" + h + ".example.com"
		if h == "paused-plain" {
			name = "plain-" + h + ".example.com"
		}
		e.fake.SetScope(h, entry("1", "first."+h+".example.com", ""), entry("2", name, name+"\n\nThe portal"))
	}
	poll()
	// The platform blacks the second out, and pauses or closes some.
	states["paused"], states["closed"], states["reopened"], states["paused-plain"] = platform.StatePaused, platform.StateClosed, platform.StatePaused, platform.StatePaused
	for _, h := range handles {
		if h == "paused-plain" {
			e.fake.SetScope(h, entry("1", "first."+h+".example.com", ""), entry("2", "plain-renamed.example.com", "The portal"))
			continue
		}
		e.fake.SetScope(h, entry("1", "first."+h+".example.com", ""), entry("2", black, "The portal"))
	}
	poll()
	// One opens again, its names back; one is no longer listed.
	states["reopened"] = platform.StateOpen
	e.fake.SetScope("reopened", entry("1", "first.reopened.example.com", ""), entry("2", "hush-reopened.example.com", "The portal"))
	poll("gone")
	return e
}

// hush finds a hidden name in a response, but for the reopened program's,
// which the platform shows again.
var hush = regexp.MustCompile(`hush-(?:paused|closed|open-hidden|gone)`)

// The changes of a program say what its Scope tab says: a name the platform
// has hidden since is hidden in them, whatever the program's state, and one
// it shows (again) is there.
func TestHiddenNamesInChanges(t *testing.T) {
	t.Parallel()
	const label = "name hidden by the platform"
	tests := []struct {
		handle string
		hidden bool
		shown  string // the name, when it isn't hidden
	}{
		{"paused", true, ""},
		{"closed", true, ""},
		{"open-hidden", true, ""},
		{"gone", true, ""},
		{"reopened", false, "hush-reopened.example.com"},
		{"paused-plain", false, "plain-paused-plain.example.com"},
	}
	for name, with := range map[string]func(*Deps){"own": func(*Deps) {}, "read-only": func(d *Deps) { d.ReadOnly = true }} {
		e := hiddenNamesEnv(t, with)
		c := e.client()
		for _, tt := range tests {
			page := "/programs/fake/" + tt.handle
			_, scopeTab := e.do(c, http.MethodGet, page+"?tab=scope", nil, nil)
			if tt.handle != "gone" && strings.Contains(scopeTab, label) != tt.hidden {
				t.Errorf("%s: %s: the Scope tab hides a name = %v, want %v", name, tt.handle, !tt.hidden, tt.hidden)
			}
			for _, path := range []string{page + "?tab=changes", page + "/changes.atom", page} {
				_, body := e.do(c, http.MethodGet, path, nil, nil)
				// A reopened program's edits still say its name was hidden once.
				if strings.Contains(body, label) != (tt.hidden || tt.handle == "reopened") {
					t.Errorf("%s: %s says a name is hidden = %v", name, path, strings.Contains(body, label))
				}
				if m := hush.FindString(body); m != "" {
					t.Errorf("%s: %s tells %s", name, path, m)
				}
				if tt.shown != "" && !strings.Contains(body, tt.shown) {
					t.Errorf("%s: %s lacks %s, which the platform shows", name, path, tt.shown)
				}
				// The row stays: what happened, only not to which asset.
				if tt.hidden && !strings.Contains(body, "Scope identifier changed: ("+label+")") {
					t.Errorf("%s: %s doesn't say the asset was edited", name, path)
				}
			}
			_, body := e.do(c, http.MethodGet, "/api/v1/changes?since=30d&program=fake/"+tt.handle, nil, nil)
			var out struct {
				Changes []struct {
					Kind, Field, Description string
					Old                      string `json:"old_value"`
					New                      string `json:"new_value"`
				}
			}
			if err := json.Unmarshal([]byte(body), &out); err != nil {
				t.Fatal(err)
			}
			kinds := map[string]bool{}
			for _, ch := range out.Changes {
				kinds[ch.Kind+" "+ch.Field] = true
				if ch.Kind == "scope_updated" && ch.Field == "identifier" && scope.HiddenName(ch.Old) && scope.HiddenName(ch.New) != tt.hidden {
					t.Errorf("%s: %s: API says %q → %q", name, tt.handle, ch.Old, ch.New)
				}
			}
			for _, k := range []string{"scope_added in_scope", "scope_updated identifier", "scope_updated instruction"} {
				if !kinds[k] {
					t.Errorf("%s: %s: API leaves out the %s change", name, tt.handle, k)
				}
			}
		}
	}
}

var pageLinks = regexp.MustCompile(`(?:href|data-href|action)="(/[^"#]*)`)

// No page, feed, export or API answer that can be reached holds a hidden
// name: every link is followed, so a new page is covered once something
// links to it, and every GET route of the API is asked.
func TestHiddenNamesNowhere(t *testing.T) {
	t.Parallel()
	for name, with := range map[string]func(*Deps){"own": func(*Deps) {}, "read-only": func(d *Deps) { d.ReadOnly, d.ClientIPHeader = true, "X-Visitor" }} {
		e := hiddenNamesEnv(t, with)
		c := e.client()
		queue := []string{"/", "/changes?since=all", "/changes?since=all&group=scope", "/changes.atom", "/settings/notifications", "/settings/notifications/new",
			"/match?q=hush", "/search?q=hush", "/match?q=example.com", "/targets?q=hush", "/programs?q=hush&state=all", "/api/v1/changes?since=30d", "/api/v1/changes?since=30d&order=newest"}
		for _, r := range (&server{}).apiRoutes() {
			method, path, _ := strings.Cut(r.Pattern, " ")
			if method != http.MethodGet {
				continue
			}
			for _, handle := range []string{"paused", "closed", "gone"} {
				queue = append(queue, strings.NewReplacer("{platform}", "fake", "{handle}", handle).Replace(path))
			}
		}
		// Each page once for each choice of what it shows; the filters and
		// sorts only narrow and reorder that.
		seen := map[string]bool{}
		key := func(raw string) string {
			u, err := url.Parse(raw)
			if err != nil {
				return ""
			}
			k := u.Path + "?"
			for _, p := range []string{"tab", "show", "feed", "group", "scope", "q"} {
				k += p + "=" + u.Query().Get(p) + "&"
			}
			return k
		}
		visited := 0
		for len(queue) > 0 {
			path := queue[0]
			queue = queue[1:]
			k := key(path)
			if k == "" || seen[k] || strings.HasPrefix(path, "/static/") || strings.HasPrefix(path, "/novnc") || strings.Contains(path, ".png") {
				continue
			}
			seen[k] = true
			visited++
			// Each request is another visitor's, or a read-only copy's limits
			// would answer most of them.
			res, body := e.do(c, http.MethodGet, path, nil, http.Header{"X-Visitor": {fmt.Sprintf("192.0.2.%d", visited%250+1)}})
			if res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= http.StatusInternalServerError {
				t.Fatalf("%s: %s = %d", name, path, res.StatusCode)
			}
			if m := hush.FindString(body); m != "" {
				i := strings.Index(body, m)
				t.Errorf("%s: %s tells a hidden name: …%s…", name, path, body[max(0, i-80):min(len(body), i+60)])
			}
			for _, l := range pageLinks.FindAllStringSubmatch(body, -1) {
				queue = append(queue, html.UnescapeString(l[1]))
			}
		}
		t.Logf("%s: %d pages", name, visited)
		if visited < 60 {
			t.Errorf("%s: only %d pages were reached", name, visited)
		}
	}
}
