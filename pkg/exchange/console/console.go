// Package console serves the Exchange console: the Operator's web app, built
// from console/ in this repository into dist/ and embedded in the Adapter.
package console

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/beckn-one/beckn-onix/core/module/handler"
)

// HandlerType is the module handler type that serves the console.
const HandlerType handler.Type = "exchangeConsole"

//go:embed all:dist
var dist embed.FS

// Config is what the app reads at start from config.json.
type Config struct {
	ExchangeID string `json:"exchangeId"`
	Authority  string `json:"authority"` // the Keycloak realm, as the browser reaches it
	ClientID   string `json:"clientId"`
	APIBase    string `json:"apiBase"`
}

// NewHandler serves the console under the module's path. Settings: issuer,
// clientId and apiBase (default /exchange/v1/operator); subscriberId is this
// exchange's id.
func NewHandler(_ context.Context, _ handler.PluginManager, cfg *handler.Config, _ string) (http.Handler, error) {
	s := cfg.Settings
	if s["issuer"] == "" || s["clientId"] == "" {
		return nil, errors.New("exchangeConsole: settings.issuer and settings.clientId are required")
	}
	api := s["apiBase"]
	if api == "" {
		api = "/exchange/v1/operator"
	}
	files, err := fs.Sub(dist, "dist")
	if err != nil {
		return nil, err
	}
	return Handler(files, cfg.BasePath, Config{ExchangeID: cfg.SubscriberID, Authority: s["issuer"], ClientID: s["clientId"], APIBase: api}), nil
}

// Handler serves files from the built app at base, config.json from cfg, and
// index.html for any other path, so the app's own routes load on refresh.
func Handler(files fs.FS, base string, cfg Config) http.Handler {
	base = "/" + strings.Trim(base, "/") + "/"
	config, _ := json.Marshal(cfg)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == strings.TrimSuffix(base, "/") {
			http.Redirect(w, r, base, http.StatusMovedPermanently)
			return
		}
		rel := strings.TrimPrefix(path.Clean(r.URL.Path), strings.TrimSuffix(base, "/"))
		rel = strings.TrimPrefix(rel, "/")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		if rel == "config.json" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(config)
			return
		}
		if rel != "" && !strings.HasPrefix(rel, ".") {
			if st, err := fs.Stat(files, rel); err == nil && !st.IsDir() {
				if strings.HasPrefix(rel, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				http.ServeFileFS(w, r, files, rel)
				return
			}
		}
		index, err := fs.ReadFile(files, "index.html")
		if err != nil {
			http.Error(w, "the console is not built into this Adapter image", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(index)
	})
}
