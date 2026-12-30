package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/scope"
)

// The SQL rule for a hidden name is scope.HiddenName.
func TestHiddenEntrySQL(t *testing.T) {
	t.Parallel()
	s := newTestStore(t, nil)
	for _, name := range []string{"", " ", ".", "█", "████████", "██ ███.███", "██\t██", " ███ ", "█a", "a█", "*.███.███", "███-██", "███/██", "███]",
		"███^", "a.example.com", "*.example.com", "192.0.2.0/24", "example app"} {
		var got bool
		if err := s.db.R.QueryRowContext(context.Background(), `SELECT `+hiddenEntry+` FROM (SELECT ? AS identifier) e`, name).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if want := scope.HiddenName(name); got != want {
			t.Errorf("hiddenEntry(%q) = %v, scope.HiddenName says %v", name, got, want)
		}
	}
}

// hiddenNamesFixture is programs in every state with an entry whose name
// the platform has blacked out since (its past values say "hush") or still
// shows ("plain"), and the changes that led there.
func hiddenNamesFixture(t *testing.T) *Store {
	t.Helper()
	s := newTestStore(t, nil)
	exec(t, s, `
		INSERT INTO programs (id, platform, handle, name, url, private, state, offers_bounty, raw, first_seen_at, last_seen_at, removed_at)
		VALUES
			(1, 'fake', 'paused', 'Paused', 'https://example.com/1', 0, 'paused', 1, '{}', '2026-01-01T00:00:00.000Z', '2026-11-01T00:00:00.000Z', NULL),
			(2, 'fake', 'closed', 'Closed', 'https://example.com/2', 0, 'closed', 1, '{}', '2026-01-01T00:00:00.000Z', '2026-11-01T00:00:00.000Z', NULL),
			(3, 'fake', 'open', 'Open', 'https://example.com/3', 0, 'open', 1, '{}', '2026-01-01T00:00:00.000Z', '2026-11-01T00:00:00.000Z', NULL),
			(4, 'fake', 'gone', 'Gone', 'https://example.com/4', 0, 'open', 1, '{}', '2026-01-01T00:00:00.000Z', '2026-11-01T00:00:00.000Z', '2026-11-02T00:00:00.000Z'),
			(5, 'fake', 'paused-plain', 'Paused, names shown', 'https://example.com/5', 0, 'paused', 1, '{}', '2026-01-01T00:00:00.000Z', '2026-11-01T00:00:00.000Z', NULL);
		INSERT INTO scope_entries (id, program_id, entry_key, in_scope, asset_type, platform_asset_type, identifier, bounty_eligible, instruction,
			content_hash, first_seen_at, updated_at, removed_at)
		VALUES
			(1, 1, 'a', 1, 'domain', 'website', '████.███', 1, 'Notes now', 'h', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', NULL),
			(2, 2, 'a', 1, 'domain', 'website', '████████', 1, '', 'h', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', '2026-06-01T00:00:00.000Z'),
			(3, 3, 'a', 1, 'domain', 'website', '███', 1, '', 'h', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', NULL),
			(4, 4, 'a', 1, 'domain', 'website', '███', 1, '', 'h', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', NULL),
			(5, 5, 'a', 1, 'domain', 'website', 'plain.example.com', 1, 'plain notes', 'h', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', NULL),
			(6, 3, 'b', 1, 'domain', 'website', 'plain-again.example.com', 1, '', 'h', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', NULL);
		INSERT INTO changes (id, occurred_at, program_id, scope_entry_id, kind, field, old_value, new_value)
		VALUES
			(1, '2026-05-01T00:00:00.000Z', 1, 1, 'scope_added', 'in_scope', '', 'hush-1.example.com'),
			(2, '2026-05-02T00:00:00.000Z', 1, 1, 'scope_added', 'in_scope', 'removed', 'hush-2.example.com'),
			(3, '2026-05-03T00:00:00.000Z', 1, 1, 'scope_updated', 'identifier', 'hush-3.example.com', '████.███'),
			(4, '2026-05-03T00:00:00.000Z', 1, 1, 'scope_updated', 'instruction', 'hush-4.example.com' || char(10, 10) || 'Notes', 'Notes now'),
			(5, '2026-05-03T00:00:00.000Z', 1, 1, 'scope_updated', 'max_severity', 'high', 'low'),
			(6, '2026-05-03T00:00:00.000Z', 1, 1, 'scope_updated', 'in_scope', 'true', 'false'),
			(7, '2026-05-03T00:00:00.000Z', 1, 1, 'scope_updated', 'added_one_day', 'hush-7.example.com', ''),
			(8, '2026-05-03T00:00:00.000Z', 1, NULL, 'state_changed', 'state', 'open', 'paused'),
			(9, '2026-06-01T00:00:00.000Z', 2, 2, 'scope_removed', 'in_scope', 'hush-9.example.com', ''),
			(10, '2026-05-03T00:00:00.000Z', 3, 3, 'scope_updated', 'identifier', 'hush-10.example.com', '███'),
			(11, '2026-05-03T00:00:00.000Z', 4, 4, 'scope_updated', 'identifier', 'hush-11.example.com', '███'),
			(12, '2026-05-03T00:00:00.000Z', 5, 5, 'scope_updated', 'identifier', 'plain-old.example.com', 'plain.example.com'),
			(13, '2026-05-03T00:00:00.000Z', 5, 5, 'scope_updated', 'instruction', 'plain old notes', 'plain notes'),
			(14, '2026-05-03T00:00:00.000Z', 3, 6, 'scope_updated', 'identifier', 'plain-again.example.com', '███'),
			(15, '2026-05-04T00:00:00.000Z', 3, 6, 'scope_updated', 'identifier', '███', 'plain-again.example.com');`)
	return s
}

// hiddenNamesWant are the fixture's changes as they may be shown: old and
// new value by ID.
var hiddenNamesWant = map[int64]struct{ name, old, cur string }{
	1:  {"paused: added under its name", "", "████.███"},
	2:  {"paused: back in scope", "removed", "████.███"},
	3:  {"paused: the edit that hid it", "████.███", "████.███"},
	4:  {"paused: past notes start with the name", "████.███", "Notes now"},
	5:  {"paused: a severity gives nothing away", "high", "low"},
	6:  {"paused: nor does the side", "true", "false"},
	7:  {"paused: a field nobody listed counts as a name", "████.███", ""},
	8:  {"paused: the program's own change", "open", "paused"},
	9:  {"closed: removed after it was hidden", "████████", ""},
	10: {"open: hidden all the same", "███", "███"},
	11: {"a removed program", "███", "███"},
	12: {"paused, but the platform shows its names", "plain-old.example.com", "plain.example.com"},
	13: {"paused, but the platform shows its names: notes", "plain old notes", "plain notes"},
	14: {"open again, its names back", "plain-again.example.com", "███"},
	15: {"open again, its names back: the edit that showed it", "███", "plain-again.example.com"},
}

// A name the platform has hidden since is in no value read from the change
// log, whoever reads it: lists, the hunt board, notifications. The rows
// themselves stay.
func TestHiddenNamesLeftOutOfChanges(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := hiddenNamesFixture(t)
	type value struct{ old, cur string }
	readers := map[string]func() (map[int64]value, error){
		"Changes": func() (map[int64]value, error) {
			list, total, err := s.Changes(ctx, ChangeFilter{})
			if total != len(hiddenNamesWant) {
				t.Errorf("Changes counts %d, want %d", total, len(hiddenNamesWant))
			}
			out := map[int64]value{}
			for _, c := range list {
				out[c.ID] = value{c.OldValue, c.NewValue}
			}
			return out, err
		},
		"Changes, flips collapsed": func() (map[int64]value, error) {
			list, _, err := s.Changes(ctx, ChangeFilter{CollapseFlips: true, Newest: true, Order: ChangesByName})
			out := map[int64]value{}
			for _, c := range list {
				out[c.ID] = value{c.OldValue, c.NewValue}
			}
			return out, err
		},
		"BoardChanges": func() (map[int64]value, error) {
			out := map[int64]value{}
			for _, states := range []bool{false, true} {
				list, err := s.BoardChanges(ctx, time.Time{}, states, 100)
				if err != nil {
					return nil, err
				}
				for _, c := range list {
					out[c.ID] = value{c.OldValue, c.NewValue}
				}
			}
			return out, nil
		},
		"NotifyChangesSince": func() (map[int64]value, error) {
			list, err := s.NotifyChangesSince(ctx, time.Time{})
			out := map[int64]value{}
			for _, c := range list {
				out[c.ID] = value{c.OldValue, c.NewValue}
			}
			return out, err
		},
	}
	for reader, read := range readers {
		got, err := read()
		if err != nil {
			t.Fatalf("%s: %v", reader, err)
		}
		if len(got) != len(hiddenNamesWant) {
			t.Errorf("%s: %d changes, want %d", reader, len(got), len(hiddenNamesWant))
		}
		for id, want := range hiddenNamesWant {
			if got[id] != (value{want.old, want.cur}) {
				t.Errorf("%s: %s: got %q → %q, want %q → %q", reader, want.name, got[id].old, got[id].cur, want.old, want.cur)
			}
		}
	}
	if n := query(t, s, `SELECT CAST(count(*) AS TEXT) FROM changes WHERE old_value LIKE 'hush%' OR new_value LIKE 'hush%'`); n != "8" {
		t.Errorf("%s changes still hold their name in the database, want all 8: reading must not rewrite it", n)
	}
}

// A seed is handed out as a file, so the names are nowhere in it; and one
// written before that (with the names) loses them when it's loaded.
func TestHiddenNamesLeftOutOfSeeds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	src := hiddenNamesFixture(t)
	migs, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	check := func(what string, s *Store) {
		t.Helper()
		for id, want := range hiddenNamesWant {
			var old, cur string
			if err := s.db.R.QueryRowContext(ctx, `SELECT old_value, new_value FROM changes WHERE id = ?`, id).Scan(&old, &cur); err != nil {
				t.Fatalf("%s: change %d: %v", what, id, err)
			}
			if old != want.old || cur != want.cur {
				t.Errorf("%s: %s: holds %q → %q, want %q → %q", what, want.name, old, cur, want.old, want.cur)
			}
		}
	}
	for _, o := range []SeedOptions{{}, {SignedOut: true}} {
		file := filepath.Join(t.TempDir(), "seed.db")
		if _, err := src.ExportSeed(ctx, file, migs, o); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(file) //nolint:gosec // the test's own file
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("hush")) || !bytes.Contains(raw, []byte("plain-old.example.com")) {
			t.Errorf("%+v: the seed's file holds a hidden name, or lacks one the platform shows", o)
		}
		dst := newTestStore(t, nil)
		if _, err := dst.ImportSeed(ctx, file, t.TempDir(), migs); err != nil {
			t.Fatal(err)
		}
		check("loaded", dst)

		// The same seed as an older build wrote it, the names still in it.
		older, err := db.Open(ctx, file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := older.W.ExecContext(ctx, `UPDATE changes SET old_value = 'hush-3.example.com' WHERE id = 3;
			UPDATE changes SET new_value = 'hush-1.example.com' WHERE id = 1`); err != nil {
			t.Fatal(err)
		}
		if err := older.Close(); err != nil {
			t.Fatal(err)
		}
		dst = newTestStore(t, nil)
		if _, err := dst.ImportSeed(ctx, file, t.TempDir(), migs); err != nil {
			t.Fatal(err)
		}
		check("loaded from an older build's seed", dst)
	}
}
