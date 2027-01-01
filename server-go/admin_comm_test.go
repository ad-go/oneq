package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdminCommunityCrud(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "r.db"), filepath.Join(dir, "k"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /admin/api/communities", handleAdminCommAdd(store))
	mux.HandleFunc("GET /admin/api/c/{comm}", handleAdminComm(store, newRegistry(), "main"))
	mux.HandleFunc("DELETE /admin/api/c/{comm}", handleAdminCommDel(store, "main"))
	mux.HandleFunc("GET /admin/", handleAdminPage())
	mux.Handle("GET /admin/static/", handleAdminStatic())
	call := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		return w
	}
	for _, name := range []string{"main", "lab"} {
		if w := call("POST", "/admin/api/communities", `{"name":"`+name+`","subnet":"10.20.0.0/24"}`); w.Code != 200 {
			t.Fatalf("create %s: %d %s", name, w.Code, w.Body)
		}
	}
	if w := call("POST", "/admin/api/communities", `{"name":"..","subnet":"10.20.0.0/24"}`); w.Code != 400 {
		t.Fatalf("dot name: %d", w.Code)
	}
	if w := call("GET", "/admin/api/c/main", ""); !strings.Contains(w.Body.String(), `"protected":true`) {
		t.Fatalf("protected flag: %s", w.Body)
	}
	if w := call("DELETE", "/admin/api/c/main?confirm=main", ""); w.Code != 409 {
		t.Fatalf("protected community deleted: %d", w.Code)
	}
	if _, err := store.db.Exec("INSERT INTO reservations (comm, name, owner, ip) VALUES ('lab','n','u','10.20.0.5')"); err != nil {
		t.Fatal(err)
	}
	if w := call("DELETE", "/admin/api/c/lab?confirm=lab", ""); w.Code != 200 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if left, err := store.ListReservations("lab"); err != nil || len(left) != 0 {
		t.Fatalf("reservations left: %v %v", left, err)
	}

	page := call("GET", "/admin/", "")
	if page.Code != 200 || page.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("page: %d", page.Code)
	}
	for _, f := range []string{"admin.js", "admin.css", "bootstrap.min.css", "bootstrap-icons.min.css", "fonts/bootstrap-icons.woff2"} {
		if w := call("GET", "/admin/static/"+f, ""); w.Code != 200 || w.Body.Len() == 0 {
			t.Fatalf("%s: %d", f, w.Code)
		}
	}
	if w := call("GET", "/admin/static/", ""); w.Code != 404 {
		t.Fatalf("directory listing: %d", w.Code)
	}
}
