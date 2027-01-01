// Token and password format wire-compatible with meshdb.py (make_token/parse_token/hash_password/
// check_password): a oneq login token or password hash created by the real Python relay verifies
// here unchanged, and vice versa — see auth_test.go for a cross-language round trip. Accounts are
// persisted via Store (store.go, SQLite). Scope: login + bearer-token auth only;
// no TOTP second factor for community accounts (the separate admin login in admin.go has one), no
// per-account node quota enforcement beyond what's checked here.
package main

import (
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"
)

const tokenTTL = time.Hour

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func unb64u(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

type tokenPayload struct {
	C string `json:"c"`
	U string `json:"u"`
	R string `json:"r"`
	G int    `json:"g"`
	E int64  `json:"e"`
}

func makeToken(secret []byte, comm, user, role string, tokgen int, now time.Time) string {
	payload, _ := json.Marshal(tokenPayload{C: comm, U: user, R: role, G: tokgen, E: now.Add(tokenTTL).Unix()})
	mac := hmac.New(sha256.New, secret)
	mac.Write(append([]byte("token"), payload...))
	return "v2." + b64u(payload) + "." + b64u(mac.Sum(nil))
}

func parseToken(secret []byte, token string, now time.Time) (*tokenPayload, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "v2" {
		return nil, errors.New("bad token format")
	}
	payload, err := unb64u(parts[1])
	if err != nil {
		return nil, err
	}
	sig, err := unb64u(parts[2])
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(append([]byte("token"), payload...))
	if subtle.ConstantTimeCompare(sig, mac.Sum(nil)) != 1 {
		return nil, errors.New("bad signature")
	}
	var d tokenPayload
	if err := json.Unmarshal(payload, &d); err != nil {
		return nil, err
	}
	if d.E <= now.Unix() {
		return nil, errors.New("expired")
	}
	return &d, nil
}

// scrypt$N$r$p$b64u(salt)$b64u(hash) — identical field order/encoding to meshdb.hash_password.
func hashPassword(password string, n int) (string, error) {
	salt := make([]byte, 16)
	if _, err := cryptorand.Read(salt); err != nil {
		return "", err
	}
	h, err := scrypt.Key([]byte(password), salt, n, 8, 1, 32)
	if err != nil {
		return "", err
	}
	return "scrypt$" + strconv.Itoa(n) + "$8$1$" + b64u(salt) + "$" + b64u(h), nil
}

func checkPassword(stored, password string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 6 || parts[0] != "scrypt" {
		return false
	}
	n, errN := strconv.Atoi(parts[1])
	r, errR := strconv.Atoi(parts[2])
	p, errP := strconv.Atoi(parts[3])
	if errN != nil || errR != nil || errP != nil {
		return false
	}
	salt, err1 := unb64u(parts[4])
	want, err2 := unb64u(parts[5])
	if err1 != nil || err2 != nil {
		return false
	}
	got, err := scrypt.Key([]byte(password), salt, n, r, p, 32)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

type authStore struct {
	secret []byte
	store  *Store
}

func newAuthStore(secret []byte, store *Store) *authStore {
	return &authStore{secret: secret, store: store}
}

func (a *authStore) addUser(comm, user, password, role string) error {
	h, err := hashPassword(password, 1<<15) // SCRYPT_N = 2**15, same as meshdb.py
	if err != nil {
		return err
	}
	return a.store.AddUser(comm, user, h, role, 5) // max_nodes=5, meshdb.py's default
}

func (a *authStore) login(comm, user, password string) (string, bool) {
	if comm == "" { // relay administrators are for /admin only
		return "", false
	}
	acc, err := a.store.GetUser(comm, user)
	if err != nil || acc == nil || acc.Disabled || !checkPassword(acc.Hash, password) {
		return "", false
	}
	return makeToken(a.secret, comm, user, acc.Role, acc.TokGen, time.Now()), true
}

type claims struct{ Comm, User, Role string }

func (a *authStore) authenticate(token string) *claims {
	d, err := parseToken(a.secret, token, time.Now())
	if err != nil {
		return nil
	}
	acc, err := a.store.GetUser(d.C, d.U)
	if err != nil || acc == nil || acc.Disabled || acc.TokGen != d.G {
		return nil
	}
	return &claims{Comm: d.C, User: d.U, Role: acc.Role}
}

// handleLogin mirrors h_login: per-IP and per-account lock-out via loginGuard (same backoff as
// server/oneqrelay.py's LoginGuard), checked before the password and cleared only on success.
func handleLogin(a *authStore, guard *loginGuard) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var body struct{ Community, User, Password string }
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		ip := clientIP(req)
		ipKey, acctKey := "ip:"+ip, "acct:"+body.Community+"/"+body.User
		if wait := guard.blocked(ipKey, acctKey); wait > 0 {
			http.Error(w, "too many failures, retry later", http.StatusTooManyRequests)
			return
		}
		tok, ok := a.login(body.Community, body.User, body.Password)
		if !ok {
			guard.failure(ipKey, acctKey)
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}
		guard.success(ipKey, acctKey)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"token": tok, "expires_in": int(tokenTTL.Seconds())})
	}
}

type claimsCtxKey struct{}

// claimsFrom reads back the *claims requireAuth put in the request context; nil if called on a
// request that didn't go through requireAuth (a bug, not a runtime possibility for wired routes).
func claimsFrom(req *http.Request) *claims {
	c, _ := req.Context().Value(claimsCtxKey{}).(*claims)
	return c
}

// requireAuth wraps a handler, requiring "Authorization: Bearer <token>" for the {comm} in the
// path, and makes the claims (community, user, role) available to it via claimsFrom — mirrors
// oneqrelay.py's self.claims(request, comm), whose return value every handler receives directly.
func requireAuth(a *authStore, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		auth := req.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			http.Error(w, "invalid or expired token", http.StatusUnauthorized)
			return
		}
		c := a.authenticate(strings.TrimSpace(auth[7:]))
		if c == nil {
			http.Error(w, "invalid or expired token", http.StatusUnauthorized)
			return
		}
		if comm := req.PathValue("comm"); comm != "" && comm != c.Comm {
			http.Error(w, "token is for another community", http.StatusForbidden)
			return
		}
		next(w, req.WithContext(context.WithValue(req.Context(), claimsCtxKey{}, c)))
	}
}

// requireCommAdmin wraps requireAuth's result, additionally requiring the community-account role
// "admin" (not the separate admin-page operator password) — mirrors the `if c["r"] != "admin"`
// checks in oneqrelay.py's h_put_relay/h_del_relay/h_put_route/h_del_route/h_put_exit_node/h_del_exit_node.
func requireCommAdmin(a *authStore, next http.HandlerFunc) http.HandlerFunc {
	return requireAuth(a, func(w http.ResponseWriter, req *http.Request) {
		if claimsFrom(req).Role != "admin" {
			http.Error(w, "administrator only", http.StatusForbidden)
			return
		}
		next(w, req)
	})
}
