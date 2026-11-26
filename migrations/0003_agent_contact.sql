-- The owner's own address for this agent (e.g. their Instinct's phone number), used only to prefill a text.
ALTER TABLE agents ADD COLUMN contact TEXT;
