package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminTOTPIsAskedExceptOnDirectPrivateAccess(t *testing.T) {
	cfg := &adminConfig{password: "pw", totpSecret: "JBSWY3DPEHPK3PXP", secret: []byte("s")}
	login := func(host, proto string) int {
		req := httptest.NewRequest("POST", "/admin/api/login", strings.NewReader(`{"password":"pw"}`))
		req.Host = host
		if proto != "" {
			req.Header.Set("X-Forwarded-Proto", proto)
		}
		rec := httptest.NewRecorder()
		handleAdminLogin(cfg, newLoginGuard())(rec, req)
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
