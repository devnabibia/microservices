package main

import (
	"context"
	"time"
)

type AuditEvent struct {
	ID           int64     `json:"id"`
	ActorUserID  *int64    `json:"actor_user_id,omitempty"`
	TargetUserID *int64    `json:"target_user_id,omitempty"`
	Action       string    `json:"action"`
	CreatedAt    time.Time `json:"created_at"`
}

func (s *Store) RecordAuditEvent(ctx context.Context, actorID, targetID *int64, action string) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO audit_events (actor_user_id, target_user_id, action)
VALUES ($1, $2, $3)
`, actorID, targetID, action)
	return err
}

func (s *Store) ListAuditEvents(ctx context.Context, limit, offset int) ([]AuditEvent, error) {
	rows, err := s.pool.Query(ctx, `
SELECT id, actor_user_id, target_user_id, action, created_at
FROM audit_events
ORDER BY created_at DESC, id DESC
LIMIT $1 OFFSET $2
`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := make([]AuditEvent, 0)
	for rows.Next() {
		var event AuditEvent
		if err := rows.Scan(&event.ID, &event.ActorUserID, &event.TargetUserID, &event.Action, &event.CreatedAt); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}
