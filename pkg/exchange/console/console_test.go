package console

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/beckn-one/beckn-onix/core/module/handler"
)

func TestHandler(t *testing.T) {
	files := fstest.MapFS{
		"index.html":    {Data: []byte("<html>app</html>")},
		"assets/app.js": {Data: []byte("js")},
	}
	h := Handler(files, "/exchange/console/", Config{ExchangeID: "a.test", Authority: "http://kc/realms/r", ClientID: "c", APIBase: "/api"})
	get := func(p string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		return rec
	}
	if r := get("/exchange/console/"); r.Code != 200 || !strings.Contains(r.Body.String(), "app") {
		t.Fatalf("index: %d %s", r.Code, r.Body)
	}
	if r := get("/exchange/console/requests"); r.Code != 200 || !strings.Contains(r.Body.String(), "app") {
		t.Fatalf("app route: %d", r.Code)
	}
	if r := get("/exchange/console/assets/app.js"); r.Code != 200 || r.Body.String() != "js" || !strings.Contains(r.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("asset: %d %v", r.Code, r.Header())
	}
	if r := get("/exchange/console/config.json"); r.Code != 200 || !strings.Contains(r.Body.String(), `"exchangeId":"a.test"`) {
		t.Fatalf("config: %d %s", r.Code, r.Body)
	}
	if r := get("/exchange/console"); r.Code != http.StatusMovedPermanently {
		t.Fatalf("no trailing slash: %d", r.Code)
	}
	if r := get("/exchange/console/../../etc/passwd"); strings.Contains(r.Body.String(), "root:") {
		t.Fatal("path traversal")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/exchange/console/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", rec.Code)
	}
}

func TestHandlerWithoutBuild(t *testing.T) {
	h := Handler(fstest.MapFS{}, "/exchange/console/", Config{})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/exchange/console/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unbuilt console: %d", rec.Code)
	}
}

func TestNewHandler(t *testing.T) {
	cfg := &handler.Config{SubscriberID: "a.test", BasePath: "/exchange/console/",
		Settings: map[string]string{"issuer": "http://kc/realms/r", "clientId": "exchange-console"}}
	h, err := NewHandler(context.Background(), nil, cfg, "exchangeConsole")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/exchange/console/config.json", nil))
	if !strings.Contains(rec.Body.String(), `"apiBase":"/exchange/v1/operator"`) {
		t.Fatalf("default apiBase: %s", rec.Body)
	}
	cfg.Settings = map[string]string{"clientId": "exchange-console"}
	if _, err := NewHandler(context.Background(), nil, cfg, "exchangeConsole"); err == nil {
		t.Fatal("missing issuer accepted")
	}
}
