package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"guard-dog-sso/internal/model"
)

type WebAuthnRepo struct {
	db *sql.DB
}

func NewWebAuthnRepo(db *sql.DB) *WebAuthnRepo {
	return &WebAuthnRepo{db: db}
}

func (r *WebAuthnRepo) Create(ctx context.Context, cred *model.WebAuthnCredential) error {
	transports := cred.Transports
	if transports == nil {
		transports = []string{}
	}
	transportsJSON, err := json.Marshal(transports)
	if err != nil {
		return err
	}
	if cred.AttestationType == "" {
		cred.AttestationType = "none"
	}
	if cred.DeviceName == "" {
		cred.DeviceName = "Passkey"
	}

	res, err := r.db.ExecContext(ctx, `
		INSERT INTO webauthn_credentials (
			user_id, credential_id, public_key, attestation_type, aaguid,
			sign_count, transports, backup_eligible, backup_state, device_name
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		cred.UserID, cred.CredentialID, cred.PublicKey, cred.AttestationType, cred.AAGUID,
		cred.SignCount, transportsJSON, cred.BackupEligible, cred.BackupState, cred.DeviceName,
	)
	if err != nil {
		if isMySQLDuplicateErr(err) {
			return ErrConflict
		}
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	cred.ID = uint64(id)
	cred.CreatedAt = time.Now().UTC()
	return nil
}

func (r *WebAuthnRepo) ListByUserID(ctx context.Context, userID uint64) ([]*model.WebAuthnCredential, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, user_id, credential_id, public_key, attestation_type, aaguid,
		       sign_count, transports, backup_eligible, backup_state, device_name, created_at, last_used_at
		FROM webauthn_credentials
		WHERE user_id = ?
		ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []*model.WebAuthnCredential
	for rows.Next() {
		c, err := scanWebAuthnCred(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, c)
	}
	return list, rows.Err()
}

func (r *WebAuthnRepo) FindByCredentialID(ctx context.Context, credentialID []byte) (*model.WebAuthnCredential, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, user_id, credential_id, public_key, attestation_type, aaguid,
		       sign_count, transports, backup_eligible, backup_state, device_name, created_at, last_used_at
		FROM webauthn_credentials
		WHERE credential_id = ?`, credentialID)
	return scanWebAuthnCred(row)
}

func (r *WebAuthnRepo) UpdateUsage(ctx context.Context, credentialID []byte, signCount uint64, backupState bool) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE webauthn_credentials
		SET sign_count = ?, backup_state = ?, last_used_at = CURRENT_TIMESTAMP(3)
		WHERE credential_id = ?`, signCount, backupState, credentialID)
	return err
}

func (r *WebAuthnRepo) Rename(ctx context.Context, id, userID uint64, name string) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE webauthn_credentials SET device_name = ? WHERE id = ? AND user_id = ?`,
		name, id, userID)
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *WebAuthnRepo) Delete(ctx context.Context, id, userID uint64) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *WebAuthnRepo) CountByUserID(ctx context.Context, userID uint64) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?`, userID).Scan(&count)
	return count, err
}

func scanWebAuthnCred(row rowScanner) (*model.WebAuthnCredential, error) {
	var (
		c          model.WebAuthnCredential
		aaguid     sql.NullString
		transports []byte
		be, bs     int
		lastUsed   sql.NullTime
	)
	err := row.Scan(
		&c.ID, &c.UserID, &c.CredentialID, &c.PublicKey, &c.AttestationType, &aaguid,
		&c.SignCount, &transports, &be, &bs, &c.DeviceName, &c.CreatedAt, &lastUsed,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("scan webauthn credential: %w", err)
	}
	if aaguid.Valid {
		s := aaguid.String
		c.AAGUID = &s
	}
	c.BackupEligible = be != 0
	c.BackupState = bs != 0
	if lastUsed.Valid {
		t := lastUsed.Time
		c.LastUsedAt = &t
	}
	if len(transports) > 0 {
		_ = json.Unmarshal(transports, &c.Transports)
	}
	if c.Transports == nil {
		c.Transports = []string{}
	}
	return &c, nil
}
