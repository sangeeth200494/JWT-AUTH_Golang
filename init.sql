--
-- PostgreSQL schema for JWT Auth Service (clean slate — zero pre-seeded users)
-- The very first user created via POST /users automatically receives the
-- 'super_admin' role. All subsequent public signups receive 'user'.
--

SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;

DROP TABLE IF EXISTS public.password_resets;
DROP TABLE IF EXISTS public.revoked_tokens;
DROP TABLE IF EXISTS public.users;

CREATE TABLE public.users (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(255) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password TEXT NOT NULL,
    full_name VARCHAR(255),
    phone_number VARCHAR(50),
    profile_picture_url TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP,
    status VARCHAR(50) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'deactive')),
    role VARCHAR(50) NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'manager', 'super_admin')),
    two_factor_enabled BOOLEAN DEFAULT FALSE,
    failed_login_attempts INTEGER DEFAULT 0,
    lock_status BOOLEAN DEFAULT FALSE,
    tokens_valid_after TIMESTAMP NULL,
    deleted_at TIMESTAMP NULL
);

CREATE TABLE public.revoked_tokens (
    jti TEXT PRIMARY KEY,
    expires_at TIMESTAMP NOT NULL
);

CREATE TABLE public.password_resets (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL,
    email VARCHAR(255) NOT NULL,
    code_hash TEXT NOT NULL,
    reset_token_hash TEXT,
    expires_at TIMESTAMP NOT NULL,
    verified_at TIMESTAMP NULL,
    attempts INTEGER DEFAULT 0,
    consumed BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_password_resets_email_consumed ON public.password_resets (email, consumed);
CREATE INDEX IF NOT EXISTS idx_password_resets_token_hash ON public.password_resets (reset_token_hash);
