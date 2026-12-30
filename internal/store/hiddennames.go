package store

// A platform can take back an asset's name: Bugcrowd blacks out the scope
// of some engagements, paused ones among them ("████████"). The scope sync
// then stores the blacked-out name over the real one, so everything that
// reads scope entries shows it as hidden (scope.HiddenName), but the change
// log still holds the name from before. It must not tell what the
// program's own page doesn't, so a query that returns a change's old or
// new value to show or copy it (lists, feeds, the API, the hunt board,
// notifications, seeds) selects it through shownValue, never the column
// itself.
//
// The rule is the scope entry's as it is now, whatever the program's
// state: a paused, closed or removed program whose names the platform
// shows keeps them in its changes, and names a reopened program shows again
// are back in all of them. Nothing in the change log is rewritten.

// hiddenEntry is scope.HiddenName of scope entry e, for SQL: at least one
// block, and nothing but blocks, dots and blanks. NULL without an entry.
const hiddenEntry = `(e.identifier GLOB '*█*' AND e.identifier NOT GLOB '*[^█. ' || char(9) || ']*')`

// shownValue is the SQL for col ("old_value" or "new_value") of change c as
// it may be shown, e being the scope entry it's about (LEFT JOIN
// scope_entries e ON e.id = c.scope_entry_id). For an entry whose name is
// hidden that's the blacked-out name in place of any value that could give
// the real one away: its identifiers and its past notes, which often start
// with the name. What can't is kept (a type, a severity, whether it's in
// scope, that it was "removed" before, the notes the entry has now), and so
// is an empty value. A field not listed here counts as one that could.
func shownValue(col string) string {
	v := "c." + col
	return `CASE WHEN ` + v + ` <> '' AND ` + hiddenEntry + `
		AND NOT (c.kind = '` + ChangeScopeUpdated + `' AND c.field IN ('in_scope', 'bounty_eligible', 'asset_type', 'max_severity'))
		AND NOT (c.kind = '` + ChangeScopeUpdated + `' AND c.field = 'instruction' AND ` + v + ` = e.instruction)
		AND NOT (c.kind = '` + ChangeScopeAdded + `' AND ` + v + ` = 'removed')
		THEN e.identifier ELSE ` + v + ` END`
}

// seedValue is shownValue for a seed's copy of changes ({src} is the schema
// copied from): the seed's file is handed out as it is, so it can't hold
// the names either.
func seedValue(col string) string {
	return col + `=(SELECT ` + shownValue(col) + ` FROM {src}.changes c LEFT JOIN {src}.scope_entries e ON e.id = c.scope_entry_id
		WHERE c.id = changes.id)`
}
