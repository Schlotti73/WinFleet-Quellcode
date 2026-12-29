package repo

import "testing"

// TestUsage: eigener und gemeinsamer Anteil stimmen mit Stats überein, und
// jeder Chunk zählt je Zahl der PCs einmal.
func TestUsage(t *testing.T) {
	s, _, _ := newStore(t, true)
	pcs, levels, err := s.Index.Usage(ctx)
	must(t, err)
	if len(pcs) != 0 || len(levels) != 0 {
		t.Fatalf("leeres Repository: %+v %+v", pcs, levels)
	}
	shared := file{"gleich.bin", random(3<<20, 1)}
	run(t, s, pcA, snap1, []file{shared, {"a.bin", random(1<<20, 2)}})
	// Zweiter Stand desselben PCs: macht nichts gemeinsam.
	run(t, s, pcA, snap3, []file{shared, {"a.bin", random(1<<20, 2)}})
	run(t, s, pcB, snap2, []file{shared, {"b.bin", random(2<<20, 3)}})

	pcs, levels, err = s.Index.Usage(ctx)
	must(t, err)
	st, err := s.Stats(ctx)
	must(t, err)
	if len(pcs) != 2 || pcs[0].PC != pcA || pcs[1].PC != pcB {
		t.Fatalf("PCs: %+v", pcs)
	}
	for i, u := range pcs {
		if u.Shared.Raw != 3<<20 {
			t.Errorf("PC %d: gemeinsam %d", i, u.Shared.Raw)
		}
		if u.Own.Stored != st.PCs[i].Own || u.Shared.Stored != st.PCs[i].Shared {
			t.Errorf("PC %d: %+v, Stats %+v", i, u, st.PCs[i])
		}
	}
	if len(levels) != 2 || levels[0].PCs != 1 || levels[1].PCs != 2 || levels[1].Raw != 3<<20 {
		t.Fatalf("nach Zahl der PCs: %+v", levels)
	}
	if sum := levels[0].Raw + levels[1].Raw; sum != st.Unique {
		t.Errorf("Summe %d, nach Deduplizierung %d", sum, st.Unique)
	}

	use, err := s.Index.ChunksOf(ctx, pcB)
	must(t, err)
	var own, sh int64
	for _, u := range use {
		if u.Shared {
			sh += u.Raw
		} else {
			own += u.Raw
		}
	}
	if own != pcs[1].Own.Raw || sh != pcs[1].Shared.Raw {
		t.Errorf("ChunksOf: eigen %d, gemeinsam %d, erwartet %+v", own, sh, pcs[1])
	}
}
