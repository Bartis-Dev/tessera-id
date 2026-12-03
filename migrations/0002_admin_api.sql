ALTER TABLE api_keys ADD COLUMN role TEXT NOT NULL DEFAULT 'scoped' CHECK (role IN ('scoped','admin'));

ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 1;
ALTER TABLE users ADD COLUMN locale TEXT;

ALTER TABLE groups ADD COLUMN friendly_name TEXT NOT NULL DEFAULT '';
UPDATE groups SET friendly_name = name;

ALTER TABLE clients ADD COLUMN logout_redirect_uris TEXT NOT NULL DEFAULT '[]';
ALTER TABLE clients ADD COLUMN is_public INTEGER NOT NULL DEFAULT 0;
ALTER TABLE clients ADD COLUMN pkce_required INTEGER NOT NULL DEFAULT 1;
ALTER TABLE clients ADD COLUMN is_group_restricted INTEGER NOT NULL DEFAULT 0;
ALTER TABLE clients ADD COLUMN launch_url TEXT;
-- Keeps today's behaviour: a client with allowed groups stays restricted.
UPDATE clients SET is_group_restricted = 1 WHERE id IN (SELECT client_id FROM client_groups);

-- Links minted by a scoped API key carry that key's hash so consume can re-check the key's limits.
ALTER TABLE login_links ADD COLUMN api_key_hash TEXT;

-- Scoped API keys may only invite users created through a scoped key (any scoped key, so key rotation keeps invites working).
ALTER TABLE users ADD COLUMN created_by_scoped_key INTEGER NOT NULL DEFAULT 0;

-- Links minted before this migration have an unknown origin (admin UI or a scoped key) and would skip the key binding and re-check.
DELETE FROM login_links;
