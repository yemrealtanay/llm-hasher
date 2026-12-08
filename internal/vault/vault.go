package vault

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when the requested context is unavailable.
var ErrNotFound = errors.New("context not found")

// Vault stores encrypted token mappings in SQLite.
type Vault struct {
	db  *sql.DB
	key [keySize]byte
}

// Open opens (or creates) a vault at dbPath using keyFile for encryption.
func Open(dbPath, keyFile string) (*Vault, error) {
	key, err := loadOrCreateKey(keyFile)
	if err != nil {
		return nil, fmt.Errorf("vault key: %w", err)
	}

	separator := "?"
	if strings.Contains(dbPath, "?") {
		separator = "&"
	}
	dsn := dbPath + separator + "_pragma=foreign_keys(ON)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}
	if dbPath == ":memory:" {
		db.SetMaxOpenConns(1)
	}

	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}

	return &Vault{db: db, key: key}, nil
}

// Close closes the underlying database.
func (v *Vault) Close() error {
	return v.db.Close()
}

// WriteContext runs a tokenization transaction. The first write sets the context's expiry.
func (v *Vault) WriteContext(ctx context.Context, id string, expiresAt *time.Time, write func(*ContextWriter) error) error {
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	now := time.Now().UnixMilli()
	var expiry sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT expires_at FROM contexts WHERE id = ?`, id).Scan(&expiry)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if expiresAt != nil {
			expiry = sql.NullInt64{Int64: expiresAt.UnixMilli(), Valid: true}
			if expiry.Int64 <= now {
				return ErrNotFound
			}
		}
		// Old vaults may contain tokens left behind by a delete without foreign keys.
		if _, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE context_id = ?`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO contexts (id, created_at, expires_at) VALUES (?, ?, ?)`,
			id, now, expiry); err != nil {
			return err
		}
	case err != nil:
		return err
	case expiry.Valid && expiry.Int64 <= now:
		return ErrNotFound
	}

	writer := &ContextWriter{tx: tx, key: v.key, id: id, now: now, expiry: expiry}
	if err := write(writer); err != nil {
		return err
	}
	if expiry.Valid && expiry.Int64 <= time.Now().UnixMilli() {
		return ErrNotFound
	}
	return tx.Commit()
}

// DeleteContext hard-deletes a context and all its tokens.
func (v *Vault) DeleteContext(ctx context.Context, id string) error {
	result, err := v.db.ExecContext(ctx, `DELETE FROM contexts WHERE id = ?`, id)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrNotFound
	}
	return nil
}

// ContextWriter stores token mappings within one context transaction.
type ContextWriter struct {
	tx     *sql.Tx
	key    [keySize]byte
	id     string
	now    int64
	expiry sql.NullInt64
}

// TokenFor returns an existing active mapping or inserts a new token.
func (w *ContextWriter) TokenFor(ctx context.Context, piiType, value string, generate func() (string, error)) (string, error) {
	hash := valueHash(w.key, piiType, value)
	var token string
	err := w.tx.QueryRowContext(ctx, `
		SELECT token FROM tokens
		WHERE context_id = ? AND pii_type = ? AND value_hash = ?
		  AND (expires_at IS NULL OR expires_at > ?)
		ORDER BY created_at, token LIMIT 1`, w.id, piiType, hash, w.now).Scan(&token)
	if err == nil {
		return token, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}

	encrypted, err := encrypt(w.key, []byte(value))
	if err != nil {
		return "", err
	}
	for attempt := 0; attempt < 3; attempt++ {
		token, err := generate()
		if err != nil {
			return "", err
		}
		result, err := w.tx.ExecContext(ctx, `
			INSERT INTO tokens (token, context_id, pii_type, encrypted_value, value_hash, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(token) DO NOTHING`,
			token, w.id, piiType, encrypted, hash, w.now, w.expiry)
		if err != nil {
			return "", err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return "", err
		}
		if count != 0 {
			return token, nil
		}
	}
	return "", errors.New("unable to allocate a unique token")
}

// ListByContext reads active mappings and distinguishes an empty context from a missing one.
func (v *Vault) ListByContext(ctx context.Context, id string) (map[string]string, error) {
	now := time.Now().UnixMilli()
	rows, err := v.db.QueryContext(ctx, `
		SELECT tokens.token, tokens.encrypted_value
		FROM contexts LEFT JOIN tokens
		  ON tokens.context_id = contexts.id AND (tokens.expires_at IS NULL OR tokens.expires_at > ?)
		WHERE contexts.id = ? AND (contexts.expires_at IS NULL OR contexts.expires_at > ?)`, now, id, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var values map[string]string
	for rows.Next() {
		var token sql.NullString
		var encrypted []byte
		if err := rows.Scan(&token, &encrypted); err != nil {
			return nil, err
		}
		if values == nil {
			values = make(map[string]string)
		}
		if token.Valid {
			plaintext, err := decrypt(v.key, encrypted)
			if err != nil {
				return nil, fmt.Errorf("decrypt vault value: %w", err)
			}
			values[token.String] = string(plaintext)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if values == nil {
		return nil, ErrNotFound
	}
	return values, nil
}

// ExpireOld deletes expired contexts, expired individual tokens and legacy orphan tokens.
func (v *Vault) ExpireOld(ctx context.Context) error {
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	now := time.Now().UnixMilli()
	if _, err := tx.ExecContext(ctx, `DELETE FROM contexts WHERE expires_at <= ?`, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE expires_at <= ?`, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM tokens WHERE NOT EXISTS (SELECT 1 FROM contexts WHERE contexts.id = tokens.context_id)`); err != nil {
		return err
	}
	return tx.Commit()
}
