package repo

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/Schlotti73/WinFleet/internal/backup"
	"github.com/Schlotti73/WinFleet/internal/backup/manifest"
)

// Aufräumen, Strukturprüfung und Neuaufbau lesen alle Manifeste eines PCs. Bei 42
// Ständen mit je 250.000 Chunks nennen sie jeden Chunk rund 40-mal; wer hier
// jede Nennung einzeln im Index nachschlägt, braucht bei 25 PCs Stunden.
// Deshalb: Manifeste nebeneinander lesen, jeden Chunk je PC nur einmal
// nachschlagen (Verlauf, „Ressourcenplanung: Index-Test“).

// eachChunk ruft f für jeden Chunk der Dateien eines Manifests auf und
// liefert seinen Kopf, soweit er lesbar war.
func eachChunk(ctx context.Context, s *Store, man []backup.Hash, f func(backup.Hash)) (manifest.Header, error) {
	mr, err := manifest.NewReader(s.Open(ctx, man))
	if err != nil {
		return manifest.Header{}, err
	}
	for {
		e, err := mr.Next()
		if errors.Is(err, io.EOF) {
			return mr.Header(), nil
		}
		if err != nil {
			return mr.Header(), err
		}
		for _, c := range e.Chunks {
			f(c)
		}
	}
}

// presence schlägt nach, ob Chunks im Index stehen, jeden nur einmal.
type presence struct {
	has   *sql.Stmt
	known map[backup.Hash]bool
}

func (x *Index) presence(ctx context.Context) (*presence, error) {
	has, err := x.r.PrepareContext(ctx, `SELECT 1 FROM blobs WHERE hash = ?`)
	return &presence{has: has, known: map[backup.Hash]bool{}}, err
}

func (p *presence) ok(ctx context.Context, h backup.Hash) (bool, error) {
	if ok, seen := p.known[h]; seen {
		return ok, nil
	}
	var one int
	err := p.has.QueryRowContext(ctx, h[:]).Scan(&one)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	p.known[h] = err == nil
	return err == nil, nil
}

func (p *presence) close() { p.has.Close() }

// parallel ist die Zahl der Leser nebeneinander; die halbe Maschine bleibt
// für den übrigen Dienst frei.
func parallel(n int) int { return min(n, max(1, min(4, runtime.GOMAXPROCS(0)/2))) }

// eachManifest liest mehrere Manifeste nebeneinander. chunks bekommt die
// Chunks der Dateien des Manifests i in Teilen, done einmal je Manifest
// seinen Kopf und das Ergebnis des Lesens. Beide laufen nur in der Goroutine des Aufrufers und
// brauchen keine Sperren; ein Fehler von ihnen beendet das Lesen. Liefert
// eachManifest nil, ist jedes Manifest bis zu seinem done gelesen.
func (s *Store) eachManifest(ctx context.Context, mans [][]backup.Hash, chunks func(i int, hs []backup.Hash), done func(i int, h manifest.Header, err error) error) error {
	type part struct {
		i    int
		hs   []backup.Hash
		end  bool
		head manifest.Header
		err  error
	}
	const batch = 4096
	rctx, cancel := context.WithCancel(ctx)
	parts := make(chan part, 16)
	send := func(p part) {
		select {
		case parts <- p:
		case <-rctx.Done():
		}
	}
	var next atomic.Int64
	var wg sync.WaitGroup
	for range parallel(len(mans)) {
		wg.Go(func() {
			for rctx.Err() == nil {
				i := int(next.Add(1)) - 1
				if i >= len(mans) {
					return
				}
				hs := make([]backup.Hash, 0, batch)
				head, err := eachChunk(rctx, s, mans[i], func(h backup.Hash) {
					if hs = append(hs, h); len(hs) == batch {
						send(part{i: i, hs: hs})
						hs = make([]backup.Hash, 0, batch)
					}
				})
				send(part{i: i, hs: hs, end: true, head: head, err: err})
			}
		})
	}
	// Vor der Rückgabe liest niemand mehr: Der Aufrufer darf den Index danach
	// schließen.
	defer wg.Wait()
	defer cancel()
	for left := len(mans); left > 0; {
		select {
		case p := <-parts:
			chunks(p.i, p.hs)
			if !p.end {
				continue
			}
			left--
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := done(p.i, p.head, p.err); err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
