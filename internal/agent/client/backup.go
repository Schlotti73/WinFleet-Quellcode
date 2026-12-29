package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Upload-Weg der Datensicherung (S7). Der Agent ruft ihn nur mit aktiver
// Sicherungs-Policy auf (E21).

// BackupBegin beginnt einen Lauf. Laufen beim Server schon genug
// Sicherungen, kommt ein APIError mit busy und RetryAfter.
func (c *Client) BackupBegin(ctx context.Context, req protocol.BackupBeginRequest) (protocol.BackupBeginResponse, error) {
	var r protocol.BackupBeginResponse
	err := c.do(ctx, 2*time.Minute, http.MethodPost, protocol.PathBackupBegin, req, &r)
	if err == nil && (!protocol.ValidCommandID(r.RunID) || (r.LastManifest != "" && !protocol.ValidHash(r.LastManifest)) || r.LimitBytes < 0) {
		err = fmt.Errorf("Antwort des Servers ungültig: %+v", r)
	}
	return r, err
}

// BackupHave fragt, welche Chunks fehlen; Missing sind Positionen in hashes.
func (c *Client) BackupHave(ctx context.Context, run string, hashes []string) ([]int, error) {
	var r protocol.BackupHaveResponse
	if err := c.do(ctx, protocol.BackupStepTimeout, http.MethodPost, protocol.BackupRunPath(run, protocol.BackupStepHave),
		protocol.BackupHaveRequest{Hashes: hashes}, &r); err != nil {
		return nil, err
	}
	prev := -1
	for _, i := range r.Missing {
		if i <= prev || i >= len(hashes) {
			return nil, errors.New("Antwort des Servers ungültig: Positionen")
		}
		prev = i
	}
	return r.Missing, nil
}

// BackupPack lädt einen Pack hoch (protocol.WriteBackupChunk).
func (c *Client) BackupPack(ctx context.Context, run string, pack []byte) (protocol.BackupPackResponse, error) {
	var r protocol.BackupPackResponse
	ctx, cancel := context.WithTimeout(ctx, protocol.BackupPackTimeout)
	defer cancel()
	err := doRequest(ctx, c.hc, http.MethodPost, c.base+protocol.BackupRunPath(run, protocol.BackupStepPack),
		protocol.BackupPackContentType, bytes.NewReader(pack), &r)
	return r, c.wrap(err)
}

// BackupCommit schließt den Stand ab.
func (c *Client) BackupCommit(ctx context.Context, run string, req protocol.BackupCommitRequest) (protocol.BackupCommitResponse, error) {
	var r protocol.BackupCommitResponse
	if err := req.Validate(); err != nil {
		return r, fmt.Errorf("Abschluss ungültig: %w", err)
	}
	err := c.do(ctx, protocol.BackupStepTimeout, http.MethodPost, protocol.BackupRunPath(run, protocol.BackupStepCommit), req, &r)
	return r, err
}

// BackupEnd beendet einen Lauf ohne Stand.
func (c *Client) BackupEnd(ctx context.Context, run string, req protocol.BackupEndRequest) error {
	if err := req.Validate(); err != nil {
		return fmt.Errorf("Ende ungültig: %w", err)
	}
	return c.do(ctx, time.Minute, http.MethodPost, protocol.BackupRunPath(run, protocol.BackupStepEnd), req, nil)
}

// BackupProgress meldet den Fortschritt eines Laufs (E35), ohne
// Wiederholung.
func (c *Client) BackupProgress(ctx context.Context, run string, p protocol.BackupProgress) error {
	return c.do(ctx, 10*time.Second, http.MethodPost, protocol.BackupRunPath(run, protocol.BackupStepProgress), p, nil)
}

// RestoreAllow meldet den lokalen Vermerk für den Modus original fürs
// Audit-Log (S8, S17).
func (c *Client) RestoreAllow(ctx context.Context, r protocol.RestoreAllow) error {
	return c.do(ctx, time.Minute, http.MethodPost, protocol.PathRestoreAllow, r, nil)
}
