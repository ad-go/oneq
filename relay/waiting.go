// Devices with no settings yet. A new client announces itself and asks again every few seconds; an
// administrator picks it on /admin and sends it an account's settings (never a password), which it
// takes at its next question. Nothing is stored: a relay that restarts hears from the device again.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	waitingTTL    = 30 * time.Second // without a question from the device
	waitingMax    = 200
	waitingPerIP  = 10
	waitingNameSz = 64
)

var waitingTokenRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

type waitingDevice struct {
	ID   string `json:"id"` // hash of the device's token
	Code string `json:"code"`
	Name string `json:"name"`
	OS   string `json:"os"`
	IP   string `json:"ip"`

	seen     time.Time
	settings map[string]any // set by an administrator, handed out once
}

type waitingList struct {
	mu   sync.Mutex
	byID map[string]*waitingDevice
	now  func() time.Time
}

func newWaitingList() *waitingList {
	return &waitingList{byID: map[string]*waitingDevice{}, now: time.Now}
}

func (l *waitingList) prune() {
	for id, d := range l.byID {
		if l.now().Sub(d.seen) > waitingTTL {
			delete(l.byID, id)
		}
	}
}

// printable keeps what can be shown on the page.
func printable(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s))
	if r := []rune(s); len(r) > waitingNameSz {
		s = string(r[:waitingNameSz])
	}
	return s
}

// POST /v1/waiting {"token","name","os"}: 200 with the settings once they were sent, else 202 {"code"}.
func (l *waitingList) handleAsk() http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var body struct{ Token, Name, OS string }
		if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 1024)).Decode(&body); err != nil || !waitingTokenRe.MatchString(body.Token) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256([]byte(body.Token))
		id := hex.EncodeToString(sum[:])
		ip := clientIP(req)
		l.mu.Lock()
		defer l.mu.Unlock()
		l.prune()
		d := l.byID[id]
		if d == nil {
			same := 0
			for _, o := range l.byID {
				if o.IP == ip {
					same++
				}
			}
			if len(l.byID) >= waitingMax || same >= waitingPerIP {
				http.Error(w, "too many devices waiting", http.StatusTooManyRequests)
				return
			}
			d = &waitingDevice{ID: id, Code: strings.ToUpper(id[:4])}
			l.byID[id] = d
		}
		d.Name, d.OS, d.IP, d.seen = printable(body.Name), printable(body.OS), ip, l.now()
		if d.settings != nil {
			delete(l.byID, id)
			writeJSON(w, d.settings)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(map[string]string{"code": d.Code})
	}
}

// GET /admin/api/waiting: relay and community administrators.
func (l *waitingList) handleList() http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if s := scopeFrom(req); s.User != "" && s.Role != "admin" {
			writeJSON(w, map[string]any{"devices": []any{}})
			return
		}
		l.mu.Lock()
		l.prune()
		out := []waitingDevice{}
		for _, d := range l.byID {
			if d.settings == nil {
				out = append(out, *d)
			}
		}
		l.mu.Unlock()
		sort.Slice(out, func(i, j int) bool { return out[i].Name+out[i].ID < out[j].Name+out[j].ID })
		writeJSON(w, map[string]any{"devices": out})
	}
}

// POST /admin/api/c/{comm}/users/{user}/push {"device": id, "name": optional}
func (l *waitingList) handlePush(store *Store, fpm *fedPeerManager) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, user := req.PathValue("comm"), req.PathValue("user")
		var body struct{ Device, Name string }
		if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 1024)).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if body.Name != "" && !nameRe.MatchString(body.Name) {
			http.Error(w, "invalid device name", http.StatusBadRequest)
			return
		}
		if !enrollHostRe.MatchString(req.Host) {
			http.Error(w, "open the page by the relay's host name", http.StatusBadRequest)
			return
		}
		acc, err := store.GetUser(comm, user)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if acc == nil || acc.Disabled {
			http.Error(w, "unknown or disabled user", http.StatusNotFound)
			return
		}
		settings, _ := buildNodeSettings(&NodeRecord{Owner: user, Name: body.Name}, comm, "--------", fpm, req.Host, "")
		l.mu.Lock()
		defer l.mu.Unlock()
		l.prune()
		d := l.byID[body.Device]
		if d == nil {
			http.Error(w, "this device is not waiting any more", http.StatusNotFound)
			return
		}
		d.settings = settings
		writeJSON(w, map[string]bool{"ok": true})
	}
}
