package client

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Datenweg für backup.restore (S7, S8). Der Server liefert nur für einen
// laufenden Auftrag dieses PCs und nur Chunks aus dessen Liste.

// RestoreList schreibt die Liste des Auftrags nach w. Ob sie vollständig
// ist, zeigt erst ihre Endzeile (manifest.Reader).
func (c *Client) RestoreList(ctx context.Context, job string, w io.Writer) error {
	return c.get(ctx, 20*time.Minute, protocol.RestoreListPath(job), func(r io.Reader) error {
		_, err := io.Copy(w, r)
		return err
	})
}

// RestoreChunk holt einen Chunk. Den Hash prüft der Aufrufer.
func (c *Client) RestoreChunk(ctx context.Context, job, hash string) ([]byte, error) {
	var b []byte
	err := c.get(ctx, 5*time.Minute, protocol.RestoreChunkPath(job, hash), func(r io.Reader) error {
		var err error
		b, err = io.ReadAll(io.LimitReader(r, protocol.MaxBackupChunk+1))
		if err == nil && len(b) > protocol.MaxBackupChunk {
			err = fmt.Errorf("Chunk größer als %d Byte", protocol.MaxBackupChunk)
		}
		return err
	})
	return b, err
}

func (c *Client) get(ctx context.Context, timeout time.Duration, path string, read func(io.Reader) error) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return c.wrap(apiError(resp))
	}
	return read(resp.Body)
}
