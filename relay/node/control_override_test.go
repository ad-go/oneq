package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoadRelayOverrideMissingFileIsNilNotError(t *testing.T) {
	urls, err := loadRelayOverride(filepath.Join(t.TempDir(), "does-not-exist.json"))
	if err != nil {
		t.Fatalf("missing file should not be an error: %v", err)
	}
	if urls != nil {
		t.Fatalf("got %v, want nil", urls)
	}
}

func TestSaveLoadRelayOverrideRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "override.json")
	want := []string{"https://x.example.org", "https://y.example.org"}
	if err := saveRelayOverride(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := loadRelayOverride(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestLoadRelayOverrideBadJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "override.json")
	if err := os.WriteFile(path, []byte("not json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRelayOverride(path); err == nil {
		t.Fatal("expected an error for malformed JSON")
	}
}
