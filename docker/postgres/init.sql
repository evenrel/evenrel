DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'evenrel_owner') THEN
        CREATE ROLE evenrel_owner LOGIN PASSWORD 'dev-owner-password';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'evenrel_app') THEN
        CREATE ROLE evenrel_app LOGIN PASSWORD 'dev-app-password';
    END IF;
END
$$;

GRANT CONNECT ON DATABASE evenrel TO evenrel_owner, evenrel_app;
GRANT USAGE, CREATE ON SCHEMA public TO evenrel_owner;
