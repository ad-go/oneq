// Enrollment of a new device: an admin issues a one-time code for a user; the client trades it for the
// connection settings (never a password). The code is good only on the relay that issued it: the table is
// not replicated, so it cannot be used a second time on another relay before the two have synchronised.
package main

import (
	cryptorand "crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"rsc.io/qr"
)

const (
	enrollTTL     = 24 * time.Hour
	enrollCodeLen = 24 // base32 characters, 120 bits
)

var (
	enrollCodeRe = regexp.MustCompile(`^[a-z2-7]{24}$`)
	// what a Windows installer is called when it carries a code: <name>~<relay host>~<code>.msi ("+" before a port)
	enrollFileRe = regexp.MustCompile(`^oneq-client-windows-x64~[A-Za-z0-9.-]+(\+[0-9]{1,5})?~([a-z2-7]{24})\.msi$`)
	// the relay's own name as it goes into a link and a file name
	enrollHostRe = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)
)

const enrollSchema = `CREATE TABLE IF NOT EXISTS enrollments (
	hash TEXT PRIMARY KEY, comm TEXT NOT NULL, user TEXT NOT NULL, name TEXT NOT NULL, exp INTEGER NOT NULL)`

func codeHash(code string) string {
	h := sha256.Sum256([]byte(code))
	return hex.EncodeToString(h[:])
}

func (s *Store) addEnrollment(comm, user, name string, now time.Time) (string, error) {
	b := make([]byte, 15)
	if _, err := cryptorand.Read(b); err != nil {
		return "", err
	}
	code := strings.ToLower(base32.StdEncoding.EncodeToString(b))
	if _, err := s.db.Exec("DELETE FROM enrollments WHERE exp <= ?", now.Unix()); err != nil {
		return "", err
	}
	_, err := s.db.Exec("INSERT INTO enrollments (hash, comm, user, name, exp) VALUES (?, ?, ?, ?, ?)",
		codeHash(code), comm, user, name, now.Add(enrollTTL).Unix())
	return code, err
}

// takeEnrollment uses the code up: one statement, so two requests cannot both get it.
func (s *Store) takeEnrollment(code string, now time.Time) (comm, user, name string, ok bool, err error) {
	err = s.db.QueryRow("DELETE FROM enrollments WHERE hash = ? AND exp > ? RETURNING comm, user, name",
		codeHash(code), now.Unix()).Scan(&comm, &user, &name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", false, nil
	}
	return comm, user, name, err == nil, err
}

func (s *Store) enrollmentValid(code string, now time.Time) bool {
	var one int
	return s.db.QueryRow("SELECT 1 FROM enrollments WHERE hash = ? AND exp > ?", codeHash(code), now.Unix()).Scan(&one) == nil
}

// POST /admin/api/c/{comm}/users/{user}/enroll
func handleAdminEnroll(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		comm, user := req.PathValue("comm"), req.PathValue("user")
		var body struct{ Name string }
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if body.Name != "" && !nameRe.MatchString(body.Name) {
			http.Error(w, "device name: letters, digits and _ . @ -", http.StatusBadRequest)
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
		code, err := store.addEnrollment(comm, user, body.Name, time.Now())
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		link := "oneq://" + req.Host + "/" + code
		// the QR leads to a page any camera can open; it offers the installer and the link
		page := "https://" + req.Host + "/enroll#" + code
		img, err := qr.Encode(page, qr.M)
		if err != nil {
			http.Error(w, "cannot draw the code", http.StatusInternalServerError)
			return
		}
		img.Scale = 5
		out := map[string]any{"link": link, "page": page, "qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(img.PNG()),
			"expires_in": int(enrollTTL.Seconds()), "windows": ""}
		if downloadURL != "" {
			out["windows"] = "/enroll/dl/oneq-client-windows-x64~" + strings.Replace(req.Host, ":", "+", 1) + "~" + code + ".msi"
		}
		writeJSON(w, out)
	}
}

// POST /v1/enroll {"code": ...}: the settings of the account the code was made for, once.
func handleEnroll(store *Store, fpm *fedPeerManager) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var body struct{ Code string }
		if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 1024)).Decode(&body); err != nil || !enrollCodeRe.MatchString(body.Code) {
			http.Error(w, "bad enrollment code", http.StatusBadRequest)
			return
		}
		comm, user, name, ok, err := store.takeEnrollment(body.Code, time.Now())
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		if ok {
			acc, err := store.GetUser(comm, user)
			ok = err == nil && acc != nil && !acc.Disabled
		}
		if !ok {
			http.Error(w, "this code was already used or has expired", http.StatusNotFound)
			return
		}
		out, _ := buildNodeSettings(&NodeRecord{Owner: user, Name: name}, comm, "--------", fpm, req.Host, "")
		writeJSON(w, out)
	}
}

// GET /enroll/dl/{file}: the Windows installer under a name that carries the code, from the download
// directory. Served only while the code is unused, so it is no open proxy.
func handleEnrollDownload(store *Store) http.HandlerFunc {
	client := &http.Client{Timeout: 10 * time.Minute}
	return func(w http.ResponseWriter, req *http.Request) {
		m := enrollFileRe.FindStringSubmatch(req.PathValue("file"))
		if m == nil || downloadURL == "" || !store.enrollmentValid(m[2], time.Now()) {
			http.Error(w, "this link was already used or has expired", http.StatusNotFound)
			return
		}
		src, err := http.NewRequestWithContext(req.Context(), http.MethodGet, downloadURL+"oneq-client-windows-x64.msi", nil)
		if err != nil {
			http.Error(w, "bad download address", http.StatusBadGateway)
			return
		}
		resp, err := client.Do(src)
		if err != nil {
			http.Error(w, "the installer cannot be fetched", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			http.Error(w, "the installer cannot be fetched", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/x-msi")
		w.Header().Set("Content-Disposition", `attachment; filename="`+req.PathValue("file")+`"`)
		if resp.ContentLength >= 0 {
			w.Header().Set("Content-Length", resp.Header.Get("Content-Length"))
		}
		io.Copy(w, resp.Body)
	}
}
