// GET /v1/health: mirrors oneqrelay.py's h_health exactly ({"status":"ok","origin":...,"peers":...,
// "links":[...]} plus an optional "stun" object) — unauthenticated, used by the Docker healthcheck
// script (/usr/local/bin/healthcheck's "oneqrelay (/v1/health) nu raspunde ok" check) and by anything
// else that wants a cheap liveness probe. This relay never had the route at all until 2026-11-13,
// so every real deployment's healthcheck had been failing continuously since the Go cutover.
package main

import (
	"encoding/json"
	"net/http"
	"sort"
)

func handleHealth(origin string, fedPeerCount int, fl *fedLinks, stunCfg *stunInfo) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		links := fl.names()
		sort.Strings(links)
		out := map[string]any{
			"status": "ok",
			"origin": origin,
			"peers":  fedPeerCount,
			"links":  links,
		}
		if stunCfg != nil {
			out["stun"] = map[string]any{
				"port": stunCfg.Port, "alt_port": stunCfg.AltPort, "change_port": stunCfg.ChangePort,
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	}
}
