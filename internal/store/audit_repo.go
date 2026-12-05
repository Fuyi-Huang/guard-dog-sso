package store

import (
	"context"
	"database/sql"
	"encoding/json"

	"guard-dog-sso/internal/model"
)

type AuditRepo struct {
	db *sql.DB
}

func NewAuditRepo(db *sql.DB) *AuditRepo {
	return &AuditRepo{db: db}
}

func (r *AuditRepo) Record(ctx context.Context, userID *uint64, eventType, authMethod, ip, ua string, detail map[string]any) {
	if r == nil || r.db == nil {
		return
	}
	if detail == nil {
		detail = map[string]any{}
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		raw = []byte("{}")
	}
	if len(ua) > 512 {
		ua = ua[:512]
	}
	_, _ = r.db.ExecContext(ctx, `
		INSERT INTO login_audit_logs (user_id, event_type, auth_method, ip, user_agent, detail)
		VALUES (?, ?, ?, ?, ?, ?)`,
		userID, eventType, authMethod, ip, ua, raw,
	)
}

func (r *AuditRepo) ListByUser(ctx context.Context, userID uint64, limit int) ([]*model.LoginAuditLog, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, user_id, event_type, auth_method, ip, user_agent, detail, created_at
		FROM login_audit_logs
		WHERE user_id = ?
		ORDER BY id DESC
		LIMIT ?`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAuditRows(rows)
}

func (r *AuditRepo) ListRecent(ctx context.Context, limit int) ([]*model.LoginAuditLog, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, user_id, event_type, auth_method, ip, user_agent, detail, created_at
		FROM login_audit_logs
		ORDER BY id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAuditRows(rows)
}

func scanAuditRows(rows *sql.Rows) ([]*model.LoginAuditLog, error) {
	var out []*model.LoginAuditLog
	for rows.Next() {
		var (
			item   model.LoginAuditLog
			uid    sql.NullInt64
			ip     sql.NullString
			ua     sql.NullString
			detail []byte
		)
		if err := rows.Scan(&item.ID, &uid, &item.EventType, &item.AuthMethod, &ip, &ua, &detail, &item.CreatedAt); err != nil {
			return nil, err
		}
		if uid.Valid {
			v := uint64(uid.Int64)
			item.UserID = &v
		}
		if ip.Valid {
			item.IP = ip.String
		}
		if ua.Valid {
			item.UserAgent = ua.String
		}
		item.Detail = json.RawMessage(detail)
		out = append(out, &item)
	}
	return out, rows.Err()
}
