-- +goose Up
ALTER TABLE directory_users ADD COLUMN scim_phone_numbers jsonb NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(scim_phone_numbers) = 'array' AND jsonb_array_length(scim_phone_numbers) <= 16);

-- +goose Down
-- Forward-only migrations: add a compensating migration if removal is required.
