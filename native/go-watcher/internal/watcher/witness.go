package watcher

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

// KeyEventRecord mirrors a validated Sovereign KeyEvent envelope in the append-only KERI log.
type KeyEventRecord struct {
	IdentityRootHash string `json:"identity_root_hash"`
	Seq              uint64 `json:"seq"`
	EventHashHex     string `json:"event_hash_hex"`
	RawPayloadHex    string `json:"raw_payload_hex"`
	WitnessedAtUnix  int64  `json:"witnessed_at_unix"`
}

// DuplicityProof records cryptographic evidence of equivocation (two distinct events at same seq).
type DuplicityProof struct {
	IdentityRootHash string `json:"identity_root_hash"`
	Seq              uint64 `json:"seq"`
	EventAHashHex    string `json:"event_a_hash_hex"`
	EventBHashHex    string `json:"event_b_hash_hex"`
	DetectedAtUnix   int64  `json:"detected_at_unix"`
}

// WitnessWatcher implements high-concurrency KeyLogService witness & equivocation detection.
type WitnessWatcher struct {
	mu              sync.RWMutex
	events          map[string]map[uint64]KeyEventRecord
	duplicityProofs []DuplicityProof
	blacklistedOrbs map[string]bool
}

func NewWitnessWatcher() *WitnessWatcher {
	return &WitnessWatcher{
		events:          make(map[string]map[uint64]KeyEventRecord),
		duplicityProofs: make([]DuplicityProof, 0),
		blacklistedOrbs: make(map[string]bool),
	}
}

// ObserveEvent records an observed key event and emits a DuplicityProof if a conflicting
// event already exists at the same sequence number.
func (w *WitnessWatcher) ObserveEvent(identityRoot string, seq uint64, eventHashHex string, sourceOrbID string) (*DuplicityProof, error) {
	if identityRoot == "" || eventHashHex == "" {
		return nil, errors.New("identityRoot and eventHashHex are required")
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if _, ok := w.events[identityRoot]; !ok {
		w.events[identityRoot] = make(map[uint64]KeyEventRecord)
	}

	if existing, exists := w.events[identityRoot][seq]; exists {
		if existing.EventHashHex == eventHashHex {
			return nil, nil
		}

		proof := DuplicityProof{
			IdentityRootHash: identityRoot,
			Seq:              seq,
			EventAHashHex:    existing.EventHashHex,
			EventBHashHex:    eventHashHex,
			DetectedAtUnix:   time.Now().Unix(),
		}
		w.duplicityProofs = append(w.duplicityProofs, proof)
		if sourceOrbID != "" {
			w.blacklistedOrbs[sourceOrbID] = true
		}
		return &proof, errors.New("equivocation detected: conflicting event at same seq")
	}

	w.events[identityRoot][seq] = KeyEventRecord{
		IdentityRootHash: identityRoot,
		Seq:              seq,
		EventHashHex:     eventHashHex,
		WitnessedAtUnix:  time.Now().Unix(),
	}

	return nil, nil
}

func (w *WitnessWatcher) IsBlacklisted(orbID string) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.blacklistedOrbs[orbID]
}

func (w *WitnessWatcher) DuplicityProofs() []DuplicityProof {
	w.mu.RLock()
	defer w.mu.RUnlock()
	out := make([]DuplicityProof, len(w.duplicityProofs))
	copy(out, w.duplicityProofs)
	return out
}

func (w *WitnessWatcher) HeartbeatDigest(nonce []byte) string {
	sum := sha512.Sum512_256(nonce)
	return hex.EncodeToString(sum[:])
}
