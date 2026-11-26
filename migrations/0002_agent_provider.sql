ALTER TABLE agents ADD COLUMN provider TEXT NOT NULL DEFAULT 'other' CHECK (provider IN ('other', 'muse', 'instinct', 'grok'));
