// Logins to /admin with a community account. Such a session sees and (role admin) manages that community
// only; the relay administrator (the admin password, a login approved by a oneq client, or an account with no
// community and role admin) keeps everything.
// Every community account has its own TOTP secret, replicated between federated relays, encrypted with a key
// derived from the federation secret.
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// adminScope is who is logged in; the zero value is the relay administrator.
type adminScope struct{ Comm, User, Role string }

type scopeCtxKey struct{}

func scopeFrom(req *http.Request) adminScope {
	s, _ := req.Context().Value(scopeCtxKey{}).(adminScope)
	return s
}

type scopePayload struct {
	C string `json:"c"`
	U string `json:"u"`
	G int    `json:"g"`
	E int64  `json:"e"`
}

func scopeMAC(secret, payload []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write(append([]byte("admincomm"), payload...))
	return mac.Sum(nil)
}

func makeScopeToken(secret []byte, comm, user string, tokgen int, now time.Time) string {
	payload, _ := json.Marshal(scopePayload{C: comm, U: user, G: tokgen, E: now.Add(adminTokenTTL).Unix()})
	return "c1." + b64u(payload) + "." + b64u(scopeMAC(secret, payload))
}

// checkScopeToken also asks the database: a disabled or deleted account, or a changed password, ends the
// session, and the role is the one the account has now.
func checkScopeToken(secret []byte, store *Store, token string, now time.Time) (adminScope, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "c1" {
		return adminScope{}, false
	}
	payload, err1 := unb64u(parts[1])
	sig, err2 := unb64u(parts[2])
	if err1 != nil || err2 != nil || !hmac.Equal(sig, scopeMAC(secret, payload)) {
		return adminScope{}, false
	}
	var d scopePayload
	if json.Unmarshal(payload, &d) != nil || d.E <= now.Unix() {
		return adminScope{}, false
	}
	acc, err := store.GetUser(d.C, d.U)
	if err != nil || acc == nil || acc.Disabled || acc.TokGen != d.G || (d.C == "" && acc.Role != "admin") {
		return adminScope{}, false
	}
	return adminScope{Comm: d.C, User: d.U, Role: acc.Role}, true
}

// isRelayAdmin accepts the configured administrator's token and that of an account with no community.
func isRelayAdmin(cfg *adminConfig, token string) bool {
	if checkAdminToken(cfg.secret, token, time.Now()) {
		return true
	}
	if cfg.store == nil {
		return false
	}
	scope, ok := checkScopeToken(cfg.secret, cfg.store, token, time.Now())
	return ok && scope.Comm == ""
}

// requireScoped lets the relay administrator through, and a community account as far as it may go: its own
// community; changes only with role admin; and never anything belonging to an account that approves admin
// logins (protected, "community/user"), which would lead to the relay administrator's rights.
func requireScoped(cfg *adminConfig, protected []string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		token, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
		token = strings.TrimSpace(token)
		if ok && isRelayAdmin(cfg, token) {
			next(w, req)
			return
		}
		scope, valid := checkScopeToken(cfg.secret, cfg.store, token, time.Now())
		if !ok || !valid {
			http.Error(w, "invalid or expired token", http.StatusUnauthorized)
			return
		}
		comm := req.PathValue("comm")
		if comm != "" && comm != scope.Comm {
			http.Error(w, "this account belongs to another community", http.StatusForbidden)
			return
		}
		if req.Method != http.MethodGet {
			if scope.Role != "admin" {
				http.Error(w, "this account can only look", http.StatusForbidden)
				return
			}
			touches, err := touchesProtected(cfg.store, protected, comm, req)
			if err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			if touches {
				http.Error(w, "only the relay administrator may change an account that approves admin logins, or its nodes", http.StatusForbidden)
				return
			}
		}
		next(w, req.WithContext(context.WithValue(req.Context(), scopeCtxKey{}, scope)))
	}
}

// touchesProtected looks at the user and node in the path and at "user"/"owner" in the body (which is put
// back for the handler).
func touchesProtected(store *Store, protected []string, comm string, req *http.Request) (bool, error) {
	is := func(user string) bool { return user != "" && slices.Contains(protected, comm+"/"+user) }
	if is(req.PathValue("user")) {
		return true, nil
	}
	if nid := req.PathValue("nid"); nid != "" {
		n, err := store.GetNode(comm, nid)
		if err != nil {
			return false, err
		}
		if n != nil && is(n.Owner) {
			return true, nil
		}
	}
	if req.Body == nil {
		return false, nil
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, 1<<20))
	if err != nil {
		return false, err
	}
	req.Body = io.NopCloser(bytes.NewReader(raw))
	var body struct{ User, Owner string }
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&body); err != nil {
			return false, err
		}
	}
	return is(body.User) || is(body.Owner), nil
}

// ------------------------------------------------------------------ per-account TOTP

func totpAEAD(secret []byte) (cipher.AEAD, error) {
	key := sha256.Sum256(append([]byte("oneq-admin-totp:"), secret...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// userTOTP returns the account's secret, making one if there is none (or it cannot be read any more).
func (s *Store) userTOTP(fedSecret []byte, comm, user string) (secret string, enrolled bool, err error) {
	aead, err := totpAEAD(fedSecret)
	if err != nil {
		return "", false, err
	}
	var stored string
	err = s.db.QueryRow("SELECT secret, enrolled FROM admin_totp WHERE comm = ? AND user = ?", comm, user).Scan(&stored, &enrolled)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", false, err
	}
	if err == nil {
		raw, derr := base64.StdEncoding.DecodeString(stored)
		if derr == nil && len(raw) > aead.NonceSize() {
			plain, oerr := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(comm+"/"+user))
			if oerr == nil {
				return string(plain), enrolled, nil
			}
		}
	}
	key, nonce := make([]byte, 20), make([]byte, aead.NonceSize())
	if _, err := rand.Read(key); err != nil {
		return "", false, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return "", false, err
	}
	secret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(key)
	sealed := aead.Seal(nonce, nonce, []byte(secret), []byte(comm+"/"+user))
	_, err = s.db.Exec("INSERT OR REPLACE INTO admin_totp (comm, user, secret, enrolled) VALUES (?, ?, ?, 0)",
		comm, user, base64.StdEncoding.EncodeToString(sealed))
	return secret, false, err
}

func (s *Store) setTOTPEnrolled(comm, user string) error {
	_, err := s.db.Exec("UPDATE admin_totp SET enrolled = 1 WHERE comm = ? AND user = ?", comm, user)
	return err
}

func (s *Store) resetUserTOTP(comm, user string) error {
	if _, err := s.db.Exec("DELETE FROM totp_used WHERE comm = ? AND user = ?", comm, user); err != nil {
		return err
	}
	_, err := s.db.Exec("DELETE FROM admin_totp WHERE comm = ? AND user = ?", comm, user)
	return err
}

func (s *Store) enrolledUsers(comm string) (map[string]bool, error) {
	rows, err := s.db.Query("SELECT user FROM admin_totp WHERE comm = ? AND enrolled = 1", comm)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out[u] = true
	}
	return out, rows.Err()
}

func handleAdminTOTPReset(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if err := store.resetUserTOTP(req.PathValue("comm"), req.PathValue("user")); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	}
}

// communityLogin is handleAdminLogin for a community account: name and password, then its own code.
func communityLogin(cfg *adminConfig, guard *loginGuard, w http.ResponseWriter, req *http.Request, comm, user, password, code string) {
	ipKey, acctKey := "admin-ip:"+clientIP(req), "admin-acct:"+comm+"/"+user
	if guard.blocked(ipKey, acctKey) > 0 {
		http.Error(w, "too many failures, retry later", http.StatusTooManyRequests)
		return
	}
	fail := func(msg string) {
		guard.failure(ipKey, acctKey)
		http.Error(w, msg, http.StatusUnauthorized)
	}
	acc, err := cfg.store.GetUser(comm, user)
	if err != nil || acc == nil || acc.Disabled || (comm == "" && acc.Role != "admin") || !checkPassword(acc.Hash, password) {
		fail("invalid credentials")
		return
	}
	secret, enrolled, err := cfg.store.userTOTP(cfg.secret, comm, user)
	if err != nil {
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if code == "" {
		out := map[string]any{}
		if !enrolled {
			label := comm + "/" + user
			if comm == "" {
				label = "relay/" + user
			}
			if out, err = enrollment(secret, label, req.Host); err != nil {
				http.Error(w, "cannot make the QR code", http.StatusInternalServerError)
				return
			}
		}
		out["totp_required"] = true
		json.NewEncoder(w).Encode(out)
		return
	}
	step := totpMatch(secret, code, time.Now(), -1)
	if step < 0 {
		fail("invalid TOTP code")
		return
	}
	if fresh, err := cfg.store.useTOTPStep(comm, user, step); err != nil {
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	} else if !fresh {
		fail(totpUsedMessage)
		return
	}
	if !enrolled {
		if err := cfg.store.setTOTPEnrolled(comm, user); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
	}
	guard.success(ipKey, acctKey)
	json.NewEncoder(w).Encode(map[string]any{"token": makeScopeToken(cfg.secret, comm, user, acc.TokGen, time.Now()),
		"expires_in": int(adminTokenTTL.Seconds()), "community": comm, "user": user, "role": acc.Role})
}
