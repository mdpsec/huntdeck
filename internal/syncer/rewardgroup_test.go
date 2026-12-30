package syncer

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/platform/fake"
	"github.com/mdpsec/huntdeck/internal/store"
)

// rows runs a query and returns each row's columns joined by "|".
func (e *env) rows(query string, args ...any) []string {
	e.t.Helper()
	rows, err := e.db.R.QueryContext(context.Background(), query, args...)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for rows.Next() {
		vals, dest := make([]any, len(cols)), make([]any, len(cols))
		for i := range vals {
			dest[i] = &vals[i]
		}
		if err := rows.Scan(dest...); err != nil {
			e.t.Fatal(err)
		}
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = fmt.Sprint(v)
		}
		out = append(out, strings.Join(parts, "|"))
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

// Which row of the bounty table an asset is in is stored and followed, but
// is no change of the scope: the poll that says it first, for every asset
// there is, and one where it moves leave no change to notify, no new asset
// and no other updated_at.
func TestRewardGroupsAreNotAChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	in := func(id, ident, group string) platform.ScopeEntry {
		en := entry(id, ident, true)
		en.RewardGroup = group
		return en
	}
	e.fake.SetPrograms(prog("acme", false), prog("globex", true))
	e.fake.SetScope("globex", entry("9", "app.globex.example", true))
	e.fake.SetStats("acme", platform.ProgramStats{Rewards: []platform.RewardRow{{Scope: "Core", High: platform.RewardRange{Max: 900}}}})
	scope := func(first, second, third string, more ...platform.ScopeEntry) {
		e.fake.SetScope("acme", append([]platform.ScopeEntry{in("1", "*.acme.example", first), in("", "https://shop.acme.example/", second),
			in("3", "api.acme.example", third)}, more...)...)
	}
	groups := func() string { return strings.Join(e.rows(`SELECT reward_group FROM scope_entries ORDER BY id`), ",") }
	// All that the first polls stored but the groups and when a scope was read.
	stored := func() []string {
		return slices.Concat(
			e.rows(`SELECT id, entry_key, content_hash, identifier, first_seen_at, updated_at, added_at, removed_at FROM scope_entries ORDER BY id`),
			e.rows(`SELECT id, handle, scope_hash, rewards FROM programs ORDER BY id`),
			e.rows(`SELECT program_id, field, value, changed_at FROM program_values ORDER BY 1, 2`),
			e.rows(`SELECT id, kind, field FROM changes ORDER BY id`))
	}
	updated := func() string {
		times, err := e.store.ProgramTimesOf(context.Background(), []int64{1, 2})
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(times[1].UpdatedAt, times[2].UpdatedAt)
	}

	scope("", "", "") // read by a HuntDeck that didn't look
	e.poll(ModeFull, 0)
	was, wasUpdated := stored(), updated()
	if got := groups(); got != ",,," {
		t.Fatalf("groups = %q, want none", got)
	}
	for _, step := range []struct {
		name                 string
		first, second, third string
	}{
		{"every asset gets one", "Core", "Core", "Partners"},
		{"nothing new", "Core", "Core", "Partners"},
		{"one moves, one leaves", "Partners", "Core", ""},
		{"the table is gone", "", "", ""},
	} {
		scope(step.first, step.second, step.third)
		run := e.poll(ModeFull, 0)
		if run.ScopesFetched != 2 || run.Changes != 0 {
			t.Errorf("%s: %d scopes fetched, %d changes; want 2 and none", step.name, run.ScopesFetched, run.Changes)
		}
		if got, want := groups(), strings.Join([]string{step.first, step.second, step.third, ""}, ","); !sameSet(got, want) {
			t.Errorf("%s: groups = %q, want %q", step.name, got, want)
		}
		if now := stored(); !slices.Equal(now, was) {
			t.Errorf("%s: stored\n%s\nwas\n%s", step.name, strings.Join(now, "\n"), strings.Join(was, "\n"))
		}
		if now := updated(); now != wasUpdated {
			t.Errorf("%s: programs updated at %s, was %s", step.name, now, wasUpdated)
		}
	}

	// With a real change, only that one is recorded, and an entry that got
	// another key keeps up.
	e.fake.SetScope("acme", in("1", "*.acme.example", "Core"), in("", "https://shop.acme.example", "Partners"), in("3", "api.acme.example", "Core"),
		in("4", "new.acme.example", "Core"))
	run := e.poll(ModeFull, 0)
	want := []string{"acme scope_added in_scope →new.acme.example", "acme scope_updated identifier https://shop.acme.example/→https://shop.acme.example"}
	if got := e.changes(run.ID); !slices.Equal(got, want) {
		t.Errorf("changes = %q, want %q", got, want)
	}
	d, err := e.store.Program(context.Background(), "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, en := range d.Entries {
		got = append(got, en.Identifier+"="+en.RewardGroup)
	}
	slices.Sort(got)
	if want := []string{"*.acme.example=Core", "api.acme.example=Core", "https://shop.acme.example=Partners", "new.acme.example=Core"}; !slices.Equal(got, want) {
		t.Errorf("groups = %q, want %q", got, want)
	}
}

// sameSet compares two comma-separated lists whatever their order.
func sameSet(a, b string) bool {
	x, y := strings.Split(a, ","), strings.Split(b, ",")
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

// asIntigriti is the fake platform under Intigriti's name.
type asIntigriti struct{ *fake.Platform }

func (asIntigriti) Name() string { return "intigriti" }

// An install that stored Intigriti's Tier 4 and Tier 5 as "Tier 6" and
// "Tier 7" has them right after the upgrade, history too, and the next read
// finds nothing changed.
func TestUpgradeNamesIntigritiTiers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	d, err := db.Open(ctx, filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	migs, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	before := slices.IndexFunc(migs, func(m db.Migration) bool { return m.Version == 69 })
	log := slog.New(slog.DiscardHandler)
	if _, err := d.Migrate(ctx, migs[:before], t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	max := func(v float64) platform.RewardRange { return platform.RewardRange{Max: v} }
	table := []platform.RewardRow{{Scope: "Tier 2", High: max(900)}, {Scope: "Tier 4", High: max(300)}, {Scope: "Tier 5", High: max(100)}}
	right := rewardsJSON(table)
	wrong := strings.NewReplacer("Tier 4", "Tier 6", "Tier 5", "Tier 7").Replace(right)
	const at = "2026-09-30T12:00:00Z"
	for i, p := range []struct{ platform, handle, rewards string }{
		{"intigriti", "acme", wrong}, {"bugcrowd", "globex", wrong}, {"yeswehack", "hooli", `[{"scope":"Asset value: high"}]`},
	} { // globex is a program that calls its groups that
		id := i + 1
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO programs (id, platform, handle, name, url, private, state, offers_bounty, first_seen_at, last_seen_at, stats_at, rewards)
				VALUES (?, ?, ?, ?, ?, 0, 'open', 1, ?, ?, ?, ?)`, []any{id, p.platform, p.handle, p.handle, "https://platform.example/" + p.handle, at, at, at, p.rewards}},
			{`INSERT INTO program_public_stats (program_id, captured_at, rewards) VALUES (?, ?, ?)`, []any{id, at, p.rewards}},
			{`INSERT INTO changes (occurred_at, program_id, kind, field, old_value, new_value) VALUES (?, ?, 'rewards_changed', 'rewards', '[]', ?)`, []any{at, id, p.rewards}},
		} {
			if _, err := d.W.ExecContext(ctx, q.sql, q.args...); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, en := range []struct {
		program        int
		in             bool
		severity, note string
	}{
		{1, true, "Tier 4", ""}, {1, true, "Tier 5", ""}, {1, true, "No Bounty", ""}, {1, false, "", ""}, {2, true, "", ""},
		{3, true, "", "Asset value: high"}, {3, true, "", "Asset value: low"},
	} {
		if _, err := d.W.ExecContext(ctx, `INSERT INTO scope_entries (program_id, entry_key, in_scope, asset_type, platform_asset_type, identifier, bounty_eligible,
				max_severity, instruction, content_hash, first_seen_at, updated_at) VALUES (?, ?, ?, 'domain', '', 'app.example.com', 1, ?, ?, '', ?, ?)`,
			en.program, fmt.Sprint(i), en.in, en.severity, en.note, at, at); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := d.Migrate(ctx, migs, t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	e := newEnvOn(t, d)
	for _, q := range []string{`SELECT rewards FROM programs WHERE id < 3 ORDER BY id`,
		`SELECT rewards FROM program_public_stats WHERE program_id < 3 ORDER BY program_id`, `SELECT new_value FROM changes WHERE program_id < 3 ORDER BY program_id`} {
		if got := e.rows(q); !slices.Equal(got, []string{right, wrong}) {
			t.Errorf("%s:\n%q\nwant Intigriti's names right and the other program's left alone", q, got)
		}
	}
	if got, want := e.rows(`SELECT reward_group FROM scope_entries ORDER BY id`), []string{"Tier 4", "Tier 5", "", "", "", "Asset value: high", ""}; !slices.Equal(got, want) {
		t.Errorf("groups after the upgrade = %q, want %q", got, want)
	}

	e.fake.SetPrograms(prog("acme", false))
	e.fake.SetScope("acme", entry("0", "app.example.com", true))
	e.fake.SetStats("acme", platform.ProgramStats{Rewards: table})
	e.clock = e.clock.Add(48 * time.Hour)
	run, err := e.sync.Poll(ctx, asIntigriti{e.fake}, Options{Mode: ModeFull, Trigger: "manual"})
	if err != nil || run.StatsFetched != 1 {
		t.Fatalf("poll: %+v, %v", run, err)
	}
	for _, c := range e.changes(run.ID) {
		if strings.Contains(c, store.ChangeRewardsChanged) {
			t.Errorf("a change that didn't happen: %s", c)
		}
	}
}
