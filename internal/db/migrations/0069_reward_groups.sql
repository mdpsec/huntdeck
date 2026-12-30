-- reward_group is the row of the program's bounty table (programs.rewards)
-- a scope entry is in: the text of that row's scope, or '' where the
-- platform's scope doesn't say. Like the CVSS requirements (0034) it isn't
-- tracked as a scope change.
ALTER TABLE scope_entries ADD COLUMN reward_group TEXT NOT NULL DEFAULT '';

-- Intigriti's Tier 4 and Tier 5 have ids 6 and 7 in its bounty tables, and
-- were stored as "Tier 6" and "Tier 7". They get their names here, before
-- the next read compares the table with what is stored, so nobody is told
-- of a change that didn't happen; the history says it right too.
UPDATE programs
SET rewards = replace(replace(rewards, '"scope":"Tier 6"', '"scope":"Tier 4"'), '"scope":"Tier 7"', '"scope":"Tier 5"')
WHERE platform = 'intigriti' AND (instr(rewards, '"scope":"Tier 6"') OR instr(rewards, '"scope":"Tier 7"'));
UPDATE program_public_stats
SET rewards = replace(replace(rewards, '"scope":"Tier 6"', '"scope":"Tier 4"'), '"scope":"Tier 7"', '"scope":"Tier 5"')
WHERE program_id IN (SELECT id FROM programs WHERE platform = 'intigriti')
    AND (instr(rewards, '"scope":"Tier 6"') OR instr(rewards, '"scope":"Tier 7"'));
UPDATE changes
SET old_value = replace(replace(old_value, '"scope":"Tier 6"', '"scope":"Tier 4"'), '"scope":"Tier 7"', '"scope":"Tier 5"'),
    new_value = replace(replace(new_value, '"scope":"Tier 6"', '"scope":"Tier 4"'), '"scope":"Tier 7"', '"scope":"Tier 5"')
WHERE kind = 'rewards_changed' AND program_id IN (SELECT id FROM programs WHERE platform = 'intigriti');

-- What is stored already says the row for two platforms: Intigriti's tiers
-- are in max_severity, YesWeHack's asset values in the note. The others
-- say it at their next scope download.
UPDATE scope_entries SET reward_group = max_severity
WHERE in_scope = 1 AND max_severity LIKE 'Tier _' AND program_id IN (SELECT id FROM programs WHERE platform = 'intigriti');
UPDATE scope_entries SET reward_group = instruction
WHERE in_scope = 1 AND instruction LIKE 'Asset value: %' AND EXISTS (
    SELECT 1 FROM programs p, json_each(p.rewards) r
    WHERE p.id = scope_entries.program_id AND p.platform = 'yeswehack' AND json_extract(r.value, '$.scope') = scope_entries.instruction);
