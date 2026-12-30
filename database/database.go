package database

import (
	"database/sql"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/joho/godotenv"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// One shared connection pool for the whole process.
// Before, every request opened a new connection, ran CREATE TABLE,
// then closed it — slow and wasteful under load.
var (
	mu     sync.Mutex
	shared *gorm.DB
)

func DBConnection() (*gorm.DB, error) {
	mu.Lock()
	defer mu.Unlock()
	if shared != nil {
		return shared, nil
	}
	var initEr error
	func() {
		_ = godotenv.Load(".env")
		dsn := fmt.Sprintf(
			"host=%s user=%s password=%s dbname=%s port=%s sslmode=%s",
			os.Getenv("DB_HOST"), os.Getenv("DB_USER"), os.Getenv("DB_PASSWORD"),
			os.Getenv("DB_NAME"), os.Getenv("DB_PORT"), sslMode(),
		)
		db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
		if err != nil {
			initEr = err
			return
		}
		sqlDB, err := db.DB()
		if err != nil {
			initEr = err
			return
		}
		sqlDB.SetMaxOpenConns(25)
		sqlDB.SetMaxIdleConns(10)
		sqlDB.SetConnMaxLifetime(30 * time.Minute)

		if err := migrate(db); err != nil {
			initEr = err
			return
		}
		shared = db
	}()
	// On failure shared stays nil, so the next request retries
	// instead of caching the error forever.
	return shared, initEr
}

func sslMode() string {
	if v := os.Getenv("DB_SSLMODE"); v != "" {
		return v
	}
	return "disable"
}

// migrate runs once at startup, not on every request.
func migrate(db *gorm.DB) error {
	if err := db.Exec(`CREATE TABLE IF NOT EXISTS users (id BIGSERIAL PRIMARY KEY,username VARCHAR(255) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,password TEXT NOT NULL,full_name VARCHAR(255),phone_number VARCHAR(50),
    profile_picture_url TEXT,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP,status VARCHAR(50) DEFAULT 'active',role VARCHAR(50) DEFAULT 'user',two_factor_enabled BOOLEAN DEFAULT FALSE,
    failed_login_attempts INTEGER DEFAULT 0,lock_status BOOLEAN DEFAULT FALSE,deleted_at TIMESTAMP NULL);`).Error; err != nil {
		return err
	}
	if err := db.Exec(`ALTER TABLE users ADD COLUMN IF NOT EXISTS tokens_valid_after TIMESTAMP NULL;
	CREATE TABLE IF NOT EXISTS revoked_tokens (
		jti TEXT PRIMARY KEY,
		expires_at TIMESTAMP NOT NULL
	);`).Error; err != nil {
		return err
	}
	if err := db.Exec(`DO $$
	BEGIN
		IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_role_check') THEN
			ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('user', 'manager', 'super_admin')) NOT VALID;
		END IF;
		IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_status_check') THEN
			ALTER TABLE users ADD CONSTRAINT users_status_check CHECK (status IN ('active', 'deactive')) NOT VALID;
		END IF;
	END $$;`).Error; err != nil {
		return err
	}
	return db.Exec(`CREATE TABLE IF NOT EXISTS password_resets (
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
	CREATE INDEX IF NOT EXISTS idx_password_resets_email_consumed ON password_resets (email, consumed);
	CREATE INDEX IF NOT EXISTS idx_password_resets_token_hash ON password_resets (reset_token_hash);`).Error
}

// PoolStats returns the current PostgreSQL connection pool statistics if initialized.
func PoolStats() (sql.DBStats, bool) {
	mu.Lock()
	db := shared
	mu.Unlock()
	if db == nil {
		return sql.DBStats{}, false
	}
	sqlDB, err := db.DB()
	if err != nil {
		return sql.DBStats{}, false
	}
	return sqlDB.Stats(), true
}

// DBC is kept for compatibility. The pool is shared, so per-request
// handlers must NOT close it.
func DBC(db *gorm.DB) {
	log.Println("shared DB pool kept open")
}
