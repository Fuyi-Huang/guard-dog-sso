package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"guard-dog-sso/internal/model"
)

type UserRepo struct {
	db *sql.DB
}

func NewUserRepo(db *sql.DB) *UserRepo {
	return &UserRepo{db: db}
}

func (r *UserRepo) Create(ctx context.Context, u *model.User, passwordHash string) error {
	roles := u.Roles
	if len(roles) == 0 {
		roles = []string{"user"}
	}
	rolesJSON, err := json.Marshal(roles)
	if err != nil {
		return err
	}
	if u.Status == "" {
		u.Status = model.UserStatusActive
	}
	if u.SessionVersion == 0 {
		u.SessionVersion = 1
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		INSERT INTO users (username, email, email_verified, phone, phone_verified, nickname, avatar_url, roles, status, session_version)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.Username, u.Email, u.EmailVerified, u.Phone, u.PhoneVerified,
		u.Nickname, u.AvatarURL, rolesJSON, u.Status, u.SessionVersion,
	)
	if err != nil {
		if isMySQLDuplicateErr(err) {
			return ErrConflict
		}
		return err
	}
	lastID, err := res.LastInsertId()
	if err != nil {
		return err
	}
	u.ID = uint64(lastID)
	u.Roles = roles

	if passwordHash != "" {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO user_passwords (user_id, password_hash) VALUES (?, ?)`,
			u.ID, passwordHash,
		); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (r *UserRepo) FindByID(ctx context.Context, id uint64) (*model.User, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, username, email, email_verified, phone, phone_verified,
		       nickname, avatar_url, roles, status, session_version, created_at, updated_at
		FROM users WHERE id = ?`, id)
	return scanUser(row)
}

func (r *UserRepo) FindByUsername(ctx context.Context, username string) (*model.User, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, username, email, email_verified, phone, phone_verified,
		       nickname, avatar_url, roles, status, session_version, created_at, updated_at
		FROM users WHERE username = ?`, username)
	return scanUser(row)
}

func (r *UserRepo) FindByEmail(ctx context.Context, email string) (*model.User, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, username, email, email_verified, phone, phone_verified,
		       nickname, avatar_url, roles, status, session_version, created_at, updated_at
		FROM users WHERE email = ?`, email)
	return scanUser(row)
}

func (r *UserRepo) FindByPhone(ctx context.Context, phone string) (*model.User, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, username, email, email_verified, phone, phone_verified,
		       nickname, avatar_url, roles, status, session_version, created_at, updated_at
		FROM users WHERE phone = ?`, phone)
	return scanUser(row)
}

// FindByLoginIdentifier looks up by username, verified email, or verified phone.
func (r *UserRepo) FindByLoginIdentifier(ctx context.Context, identifier string) (*model.User, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, username, email, email_verified, phone, phone_verified,
		       nickname, avatar_url, roles, status, session_version, created_at, updated_at
		FROM users
		WHERE username = ?
		   OR (email = ? AND email_verified = 1)
		   OR (phone = ? AND phone_verified = 1)
		LIMIT 1`, identifier, identifier, identifier)
	return scanUser(row)
}

func (r *UserRepo) GetPasswordHash(ctx context.Context, userID uint64) (string, error) {
	var hash string
	err := r.db.QueryRowContext(ctx, `SELECT password_hash FROM user_passwords WHERE user_id = ?`, userID).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return hash, err
}

func (r *UserRepo) HasPassword(ctx context.Context, userID uint64) (bool, error) {
	var exists int
	err := r.db.QueryRowContext(ctx, `SELECT 1 FROM user_passwords WHERE user_id = ? LIMIT 1`, userID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (r *UserRepo) UpsertPassword(ctx context.Context, userID uint64, passwordHash string, bumpSessionVersion bool) (uint32, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO user_passwords (user_id, password_hash)
		VALUES (?, ?)
		ON DUPLICATE KEY UPDATE password_hash = VALUES(password_hash), updated_at = CURRENT_TIMESTAMP(3)`,
		userID, passwordHash,
	)
	if err != nil {
		return 0, err
	}

	if bumpSessionVersion {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET session_version = session_version + 1 WHERE id = ?`, userID); err != nil {
			return 0, err
		}
	}

	var ver uint32
	if err := tx.QueryRowContext(ctx, `SELECT session_version FROM users WHERE id = ?`, userID).Scan(&ver); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return ver, nil
}

func (r *UserRepo) BindPhone(ctx context.Context, userID uint64, phone string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET phone = ?, phone_verified = 1 WHERE id = ?`, phone, userID)
	if isMySQLDuplicateErr(err) {
		return ErrConflict
	}
	return err
}

func (r *UserRepo) BindEmail(ctx context.Context, userID uint64, email string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET email = ?, email_verified = 1 WHERE id = ?`, email, userID)
	if isMySQLDuplicateErr(err) {
		return ErrConflict
	}
	return err
}

func (r *UserRepo) UpdateProfile(ctx context.Context, userID uint64, nickname, avatarURL string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET nickname = ?, avatar_url = ? WHERE id = ?`, nickname, avatarURL, userID)
	return err
}

func (r *UserRepo) UpdateStatus(ctx context.Context, userID uint64, status string, bumpSessionVersion bool) error {
	var err error
	if bumpSessionVersion {
		_, err = r.db.ExecContext(ctx, `UPDATE users SET status = ?, session_version = session_version + 1 WHERE id = ?`, status, userID)
	} else {
		_, err = r.db.ExecContext(ctx, `UPDATE users SET status = ? WHERE id = ?`, status, userID)
	}
	return err
}

func (r *UserRepo) IncrementSessionVersion(ctx context.Context, userID uint64) (uint32, error) {
	if _, err := r.db.ExecContext(ctx, `UPDATE users SET session_version = session_version + 1 WHERE id = ?`, userID); err != nil {
		return 0, err
	}
	var ver uint32
	err := r.db.QueryRowContext(ctx, `SELECT session_version FROM users WHERE id = ?`, userID).Scan(&ver)
	return ver, err
}

func (r *UserRepo) List(ctx context.Context, limit, offset int) ([]*model.User, int, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}

	var total int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT id, username, email, email_verified, phone, phone_verified,
		       nickname, avatar_url, roles, status, session_version, created_at, updated_at
		FROM users
		ORDER BY id DESC
		LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var users []*model.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, 0, err
		}
		users = append(users, u)
	}
	return users, total, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanUser(row rowScanner) (*model.User, error) {
	var (
		u         model.User
		username  sql.NullString
		email     sql.NullString
		phone     sql.NullString
		rolesRaw  []byte
		emailVer  int
		phoneVer  int
	)
	err := row.Scan(
		&u.ID, &username, &email, &emailVer, &phone, &phoneVer,
		&u.Nickname, &u.AvatarURL, &rolesRaw, &u.Status, &u.SessionVersion,
		&u.CreatedAt, &u.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("scan user: %w", err)
	}
	if username.Valid {
		s := username.String
		u.Username = &s
	}
	if email.Valid {
		s := email.String
		u.Email = &s
	}
	if phone.Valid {
		s := phone.String
		u.Phone = &s
	}
	u.EmailVerified = emailVer != 0
	u.PhoneVerified = phoneVer != 0
	if len(rolesRaw) > 0 {
		if err := json.Unmarshal(rolesRaw, &u.Roles); err != nil {
			return nil, fmt.Errorf("unmarshal user roles: %w", err)
		}
	}
	if u.Roles == nil {
		u.Roles = []string{}
	}
	return &u, nil
}
