package repo

import (
	"context"

	"github.com/Schlotti73/WinFleet/internal/backup"
)

// Auswertung des Index für backup-repo analyze: was PCs gemeinsam haben.
// Alles hier liest nur.

// Amount zählt Chunks mit ihrer Größe vor und nach der Kompression.
type Amount struct {
	Chunks int64
	Raw    int64 // vor zstd
	Stored int64 // Datensätze in den Packs
}

// PCUsage ist, was ein PC in allen seinen Ständen nutzt, jeder Chunk einmal.
type PCUsage struct {
	PC     backup.ID
	Own    Amount // nur von diesem PC genutzt
	Shared Amount // auch von anderen PCs genutzt
}

// ShareLevel sind die Chunks, die genau PCs PCs nutzen. Jeder zählt einmal,
// gleich wie viele PCs ihn haben; so rechnet Abschnitt 13 des
// Datensicherung-Plans den gemeinsamen Anteil hoch.
type ShareLevel struct {
	PCs int
	Amount
}

// Usage liefert den eigenen und gemeinsamen Anteil je PC und die Chunks nach
// der Zahl der PCs, die sie nutzen.
func (x *Index) Usage(ctx context.Context) (pcs []PCUsage, levels []ShareLevel, err error) {
	rows, err := x.r.QueryContext(ctx, `
		WITH n AS (SELECT hash, COUNT(*) AS pcs FROM refs GROUP BY hash)
		SELECT r.pc, n.pcs > 1, COUNT(*), SUM(b.raw_size), SUM(b.length)
		FROM refs r JOIN n ON n.hash = r.hash JOIN blobs b ON b.hash = r.hash
		GROUP BY r.pc, n.pcs > 1 ORDER BY r.pc`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var shared bool
		var a Amount
		if err := rows.Scan(&id, &shared, &a.Chunks, &a.Raw, &a.Stored); err != nil {
			return nil, nil, err
		}
		pc, err := backup.ParseID(id)
		if err != nil {
			return nil, nil, err
		}
		if len(pcs) == 0 || pcs[len(pcs)-1].PC != pc {
			pcs = append(pcs, PCUsage{PC: pc})
		}
		if u := &pcs[len(pcs)-1]; shared {
			u.Shared = a
		} else {
			u.Own = a
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	lr, err := x.r.QueryContext(ctx, `
		SELECT n.pcs, COUNT(*), SUM(b.raw_size), SUM(b.length)
		FROM (SELECT hash, COUNT(*) AS pcs FROM refs GROUP BY hash) n JOIN blobs b ON b.hash = n.hash
		GROUP BY n.pcs ORDER BY n.pcs`)
	if err != nil {
		return nil, nil, err
	}
	defer lr.Close()
	for lr.Next() {
		var l ShareLevel
		if err := lr.Scan(&l.PCs, &l.Chunks, &l.Raw, &l.Stored); err != nil {
			return nil, nil, err
		}
		levels = append(levels, l)
	}
	return pcs, levels, lr.Err()
}

// ChunkUse ist die Größe eines Chunks und ob ihn auch andere PCs nutzen.
type ChunkUse struct {
	Raw, Stored int64
	Shared      bool
}

// ChunksOf liefert alle Chunks, die Stände des PCs nutzen.
func (x *Index) ChunksOf(ctx context.Context, pc backup.ID) (map[backup.Hash]ChunkUse, error) {
	rows, err := x.r.QueryContext(ctx, `
		SELECT r.hash, b.raw_size, b.length, EXISTS (SELECT 1 FROM refs o WHERE o.hash = r.hash AND o.pc <> r.pc)
		FROM refs r JOIN blobs b ON b.hash = r.hash WHERE r.pc = ?`, pc.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[backup.Hash]ChunkUse{}
	for rows.Next() {
		var h []byte
		var u ChunkUse
		if err := rows.Scan(&h, &u.Raw, &u.Stored, &u.Shared); err != nil {
			return nil, err
		}
		hs, err := unpackHashes(h)
		if err != nil {
			return nil, err
		}
		for _, k := range hs {
			out[k] = u
		}
	}
	return out, rows.Err()
}
