package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHandleHealth(t *testing.T) {
	fl := newFedLinks()
	fl.set("y", &safeConn{})
	fl.set("x", &safeConn{})
	stunCfg := &stunInfo{Port: 8443, AltPort: 8444, ChangePort: 8445}

	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	rec := httptest.NewRecorder()
	handleHealth("z", 2, fl, stunCfg)(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad JSON: %v", err)
	}
	if out["status"] != "ok" {
		t.Errorf("status = %v, want ok", out["status"])
	}
	if out["origin"] != "z" {
		t.Errorf("origin = %v, want z", out["origin"])
	}
	if out["peers"] != float64(2) {
		t.Errorf("peers = %v, want 2", out["peers"])
	}
	links, _ := out["links"].([]any)
	if len(links) != 2 || links[0] != "x" || links[1] != "y" {
		t.Errorf("links = %v, want sorted [x y]", links)
	}
	stun, _ := out["stun"].(map[string]any)
	if stun["port"] != float64(8443) {
		t.Errorf("stun.port = %v, want 8443", stun["port"])
	}
}

func TestHandleHealthNoStun(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	rec := httptest.NewRecorder()
	handleHealth("x", 0, newFedLinks(), nil)(rec, req)

	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	if _, ok := out["stun"]; ok {
		t.Error("stun key should be absent when no STUN is configured")
	}
}
