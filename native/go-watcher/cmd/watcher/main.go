package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"os/signal"
	"syscall"

	nsorb "github.com/nevessoftware/ns-orb-go"
	"github.com/nevessoftware/ns-sovereign-watcher/internal/watcher"
)

func main() {
	orbID := envOr("SOVEREIGN_ORB_ID", "sovereign-go-watcher")
	log.Printf("[ns-sovereign-watcher] Starting KERI witness & duplicity watcher (orb_id=%s)", orbID)

	w := watcher.NewWitnessWatcher()
	poa := nsorb.NewPortableObjectAdapter(orbID)
	_ = poa.ActivateObject("KeyLogService", nsorb.NewDynamicServant(
		"IDL:Sovereign/KeyLogService:1.0",
		map[string]nsorb.DynamicHandler{
			"heartbeat": func(_ context.Context, args []any) (any, error) {
				raw, _ := json.Marshal(args)
				return map[string]any{"digest": w.HeartbeatDigest(raw)}, nil
			},
			"duplicity_proofs": func(_ context.Context, _ []any) (any, error) {
				return w.DuplicityProofs(), nil
			},
		},
	))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("[ns-sovereign-watcher] Shutting down cleanly.")
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
