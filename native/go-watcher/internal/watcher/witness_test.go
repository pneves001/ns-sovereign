package watcher

import "testing"

func TestEquivocationDetectionAndBlacklisting(t *testing.T) {
	w := NewWitnessWatcher()

	if proof, err := w.ObserveEvent("root1", 1, "aaaa1111", "orb-1"); err != nil || proof != nil {
		t.Fatalf("expected clean observation, got err=%v proof=%v", err, proof)
	}

	// Idempotent re-observation
	if proof, err := w.ObserveEvent("root1", 1, "aaaa1111", "orb-1"); err != nil || proof != nil {
		t.Fatalf("expected idempotent observation, got err=%v", err)
	}

	// Conflicting event from rogue orb-2 at seq 1
	proof, err := w.ObserveEvent("root1", 1, "bbbb2222", "orb-2")
	if err == nil || proof == nil {
		t.Fatalf("expected duplicity proof on conflicting event")
	}
	if !w.IsBlacklisted("orb-2") {
		t.Fatalf("expected orb-2 to be blacklisted")
	}
	if len(w.DuplicityProofs()) != 1 {
		t.Fatalf("expected 1 duplicity proof")
	}
}
