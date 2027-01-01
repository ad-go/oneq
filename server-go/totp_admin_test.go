package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAdminTOTPIsAskedExceptOnDirectPrivateAccess(t *testing.T) {
	cfg := &adminConfig{user: "admin", password: "pw", totpSecret: "JBSWY3DPEHPK3PXP", secret: []byte("s")}
	login := func(host, proto string) int {
		req := httptest.NewRequest("POST", "/admin/api/login", strings.NewReader(`{"username":"admin","password":"pw"}`))
		req.Host = host
		if proto != "" {
			req.Header.Set("X-Forwarded-Proto", proto)
		}
		rec := httptest.NewRecorder()
		handleAdminLogin(cfg, newLoginGuard())(rec, req)
		// without a code, a login that needs one answers totp_required and no token
		if rec.Code == http.StatusOK && !strings.Contains(rec.Body.String(), `"token"`) {
			return http.StatusUnauthorized
		}
		return rec.Code
	}
	for _, c := range []struct {
		host, proto string
		want        int
	}{
		{"x.1q.ro", "https", http.StatusUnauthorized},
		{"x.1q.ro", "", http.StatusUnauthorized},
		{"10.10.0.221", "https", http.StatusUnauthorized},
		{"86.120.110.185", "", http.StatusUnauthorized},
		{"10.10.0.221", "", http.StatusOK},
		{"127.0.0.1:8081", "", http.StatusOK},
	} {
		if got := login(c.host, c.proto); got != c.want {
			t.Errorf("host %q proto %q: got %d, want %d", c.host, c.proto, got, c.want)
		}
	}
}

func TestEnrollMarkerNeedsAWritableDirectory(t *testing.T) {
	dir := t.TempDir()
	if got := enrollMarker(dir); got != filepath.Join(dir, "admin-totp.enrolled") {
		t.Fatalf("marker: %q", got)
	}
	if got := enrollMarker(filepath.Join(dir, "missing")); got != "" {
		t.Fatalf("unwritable directory: %q", got)
	}
}

func TestAdminTOTPEnrollment(t *testing.T) {
	file := filepath.Join(t.TempDir(), "admin.totp")
	if err := ensureAdminTOTPFile(file); err != nil {
		t.Fatal(err)
	}
	secret, err := loadAdminTOTPFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureAdminTOTPFile(file); err != nil {
		t.Fatal(err)
	}
	if again, _ := loadAdminTOTPFile(file); again != secret {
		t.Fatal("an existing secret was replaced")
	}
	cfg := &adminConfig{user: "admin", password: "pw", totpSecret: secret, secret: []byte("s"), enrollFile: file + ".enrolled"}
	login := func(user, code string) (int, string) {
		req := httptest.NewRequest("POST", "https://x.1q.ro/admin/api/login",
			strings.NewReader(`{"username":"`+user+`","password":"pw","totp":"`+code+`"}`))
		rec := httptest.NewRecorder()
		handleAdminLogin(cfg, newLoginGuard())(rec, req)
		return rec.Code, rec.Body.String()
	}
	if code, body := login("other", ""); code != http.StatusUnauthorized || strings.Contains(body, secret) {
		t.Fatalf("wrong user name: %d %s", code, body)
	}
	if _, body := login("admin", ""); !strings.Contains(body, secret) || !strings.Contains(body, "data:image/png;base64,") || strings.Contains(body, `"token"`) {
		t.Fatalf("first login must offer the code and no token: %s", body)
	}
	if code, _ := login("admin", "000000x"); code != http.StatusUnauthorized || cfg.enrolled() {
		t.Fatal("a wrong code enrolled")
	}
	if _, body := login("admin", hotp(secret, time.Now().Unix()/totpPeriod)); !strings.Contains(body, `"token"`) {
		t.Fatalf("right code: %s", body)
	}
	if _, body := login("admin", ""); strings.Contains(body, secret) || !strings.Contains(body, `"totp_required":true`) {
		t.Fatalf("the secret is offered again: %s", body)
	}
}
