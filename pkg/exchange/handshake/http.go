package handshake

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/beckn-one/beckn-onix/core/module/handler"
	"github.com/beckn-one/beckn-onix/pkg/exchange/servicetoken"
	"github.com/beckn-one/beckn-onix/pkg/plugin"
	"github.com/beckn-one/beckn-onix/pkg/plugin/definition"
)

// Handler types for module config.
const (
	HandlerTypeOperator  handler.Type = "operatorApi"
	HandlerTypeHandshake handler.Type = "handshake"
)

const maxBodyBytes = 1 << 20

// changeTimeout bounds a change once started. A change runs to the end even if
// the caller disconnects, so the registry, the purge and the HandshakeEvent are
// never left half done.
const changeTimeout = 2 * time.Minute

// detached returns r with a context that ignores the caller's cancellation and
// ends after changeTimeout, and the function that releases it.
func detached(r *http.Request) (*http.Request, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), changeTimeout)
	return r.WithContext(ctx), cancel
}

// NewSampler builds the function that takes a live sample record from a peer
// (the signed discover the sync sends, limit 1). It is set by the Adapter's
// main: the crawler that holds that code imports core/module, which imports
// this package. Left nil, a mapping can be tried only on a pasted sample.
var NewSampler func(ctx context.Context, exchangeID string, keys Keys, timeout time.Duration) (SampleFunc, error)

// SyncNow starts a sync of one exchange now. It is set by the Adapter's main
// once the crawler runs, for the same reason as NewSampler; nil means this
// Adapter does not sync, and the Operator's sync is refused.
var SyncNow func(exchangeID string) error

// Guard is the Operator module's Service, once built: the sync checks the
// schemas behind each agreed pack through it (R2.7). The Adapter's main hands
// it to the crawler, for the same reason as NewSampler.
var Guard *Service

// NewOperatorHandler serves the Operator APIs under the module's path
// (/exchange/v1/operator/), behind the Operator token check.
func NewOperatorHandler(ctx context.Context, mgr handler.PluginManager, cfg *handler.Config, _ string) (http.Handler, error) {
	svc, err := newService(ctx, mgr, cfg)
	if err != nil {
		return nil, err
	}
	auth, err := newOperatorAuth(cfg.Settings)
	if err != nil {
		return nil, err
	}
	svc.Publisher = newPublisher(cfg.Settings)
	svc.SyncNow = SyncNow
	Guard = svc
	if NewSampler != nil {
		if svc.Sample, err = NewSampler(ctx, cfg.SubscriberID, svc.Keys, 15*time.Second); err != nil {
			return nil, err
		}
	}
	return auth.Middleware(OperatorRoutes(svc, cfg.BasePath)), nil
}

// NewHandshakeHandler serves the messages other exchanges send under the
// module's path (/exchange/v1/handshake/). Each is checked by its signature.
func NewHandshakeHandler(ctx context.Context, mgr handler.PluginManager, cfg *handler.Config, _ string) (http.Handler, error) {
	svc, err := newService(ctx, mgr, cfg)
	if err != nil {
		return nil, err
	}
	return HandshakeRoutes(svc, cfg.BasePath), nil
}

// OperatorRoutes are the Operator APIs, mounted at base.
func OperatorRoutes(svc *Service, base string) http.Handler {
	base = strings.TrimRight(base, "/")
	mux := http.NewServeMux()
	route := func(pattern string, h func(w http.ResponseWriter, r *http.Request) (any, int, error)) {
		method, path, _ := strings.Cut(pattern, " ")
		mux.HandleFunc(method+" "+base+path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				var cancel context.CancelFunc
				r, cancel = detached(r)
				defer cancel()
			}
			body, status, err := h(w, r)
			if err != nil {
				writeError(w, err)
				return
			}
			writeJSON(w, status, body)
		})
	}
	ok := func(v any, err error) (any, int, error) { return v, http.StatusOK, err }

	route("GET /exchanges", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		return ok(svc.Exchanges(r.Context()))
	})
	route("GET /exchanges/{id}", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		return ok(svc.Exchange(r.Context(), r.PathValue("id")))
	})
	route("POST /exchanges/preview", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		var in struct {
			Domain string `json:"domain"`
		}
		if err := readJSON(r, &in); err != nil {
			return nil, 0, err
		}
		return ok(svc.Preview(r.Context(), strings.TrimSpace(in.Domain)))
	})
	route("POST /exchanges", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		var in struct {
			Domain      string    `json:"domain"`
			SchemaPacks []string  `json:"schemaPacks"`
			Mappings    []Mapping `json:"mappings"`
		}
		if err := readJSON(r, &in); err != nil {
			return nil, 0, err
		}
		v, err := svc.Connect(r.Context(), Actor(r.Context()), strings.TrimSpace(in.Domain), in.SchemaPacks, in.Mappings)
		return v, http.StatusCreated, err
	})
	route("POST /exchanges/{id}/suspend", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		n, err := svc.Suspend(r.Context(), Actor(r.Context()), r.PathValue("id"))
		return map[string]any{"status": statusSuspended, "deleted": n}, http.StatusOK, err
	})
	route("POST /exchanges/{id}/sync", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		err := svc.Sync(r.Context(), Actor(r.Context()), r.PathValue("id"))
		return map[string]any{"status": "started"}, http.StatusAccepted, err
	})
	route("POST /exchanges/{id}/resume", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		err := svc.Resume(r.Context(), Actor(r.Context()), r.PathValue("id"))
		return map[string]any{"status": statusActive}, http.StatusOK, err
	})
	route("POST /exchanges/{id}/packs/resume", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		var in struct {
			SchemaPack string `json:"schemaPack"`
		}
		if err := readJSON(r, &in); err != nil {
			return nil, 0, err
		}
		return ok(svc.ResumePack(r.Context(), Actor(r.Context()), r.PathValue("id"), strings.TrimSpace(in.SchemaPack)))
	})
	route("PUT /exchanges/{id}/mappings", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		var in struct {
			Mappings []Mapping `json:"mappings"`
		}
		if err := readJSON(r, &in); err != nil {
			return nil, 0, err
		}
		return ok(svc.SetMappings(r.Context(), Actor(r.Context()), r.PathValue("id"), in.Mappings))
	})
	route("GET /exchanges/{id}/mapping", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		return ok(svc.Mapping(r.Context(), r.PathValue("id"), r.URL.Query().Get("schemaPack")))
	})
	route("GET /requests/{requestId}/mapping", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		return ok(svc.RequestMapping(r.Context(), r.PathValue("requestId"), r.URL.Query().Get("schemaPack")))
	})
	route("POST /mappings/check", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		var in struct {
			Content string `json:"content"`
		}
		if err := readJSON(r, &in); err != nil {
			return nil, 0, err
		}
		return ok(svc.CheckMapping(r.Context(), in.Content))
	})
	route("POST /mappings/test", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		var in TestInput
		if err := readJSON(r, &in); err != nil {
			return nil, 0, err
		}
		in.ExchangeID, in.SchemaPack, in.MapTo = strings.TrimSpace(in.ExchangeID), strings.TrimSpace(in.SchemaPack), strings.TrimSpace(in.MapTo)
		return ok(svc.TestMapping(r.Context(), in))
	})
	route("GET /schemas", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		return ok(svc.Schema(r.Context(), strings.TrimSpace(r.URL.Query().Get("pack"))))
	})
	route("DELETE /exchanges/{id}", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		n, err := svc.Remove(r.Context(), Actor(r.Context()), r.PathValue("id"))
		return map[string]any{"status": statusAbsent, "deleted": n}, http.StatusOK, err
	})
	route("GET /requests", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		q := r.URL.Query()
		direction, state := q.Get("direction"), q.Get("state")
		if direction != "" && direction != incoming && direction != outgoing {
			return nil, 0, badRequest(errors.New("direction is incoming or outgoing"))
		}
		return ok(svc.Requests(r.Context(), direction, state))
	})
	route("POST /requests/{requestId}/approve", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		var in struct {
			SchemaPacks []string `json:"schemaPacks"`
		}
		if err := readJSON(r, &in); err != nil {
			return nil, 0, err
		}
		return ok(svc.Approve(r.Context(), Actor(r.Context()), r.PathValue("requestId"), in.SchemaPacks))
	})
	route("POST /requests/{requestId}/reject", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		return ok(svc.Reject(r.Context(), Actor(r.Context()), r.PathValue("requestId")))
	})
	route("PUT /requests/{requestId}/mappings", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		var in struct {
			Mappings []Mapping `json:"mappings"`
		}
		if err := readJSON(r, &in); err != nil {
			return nil, 0, err
		}
		return ok(svc.SetRequestMappings(r.Context(), Actor(r.Context()), r.PathValue("requestId"), in.Mappings))
	})
	route("POST /requests/{requestId}/withdraw", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		return ok(svc.Withdraw(r.Context(), Actor(r.Context()), r.PathValue("requestId")))
	})
	route("POST /requests/{requestId}/resend", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		return ok(svc.Resend(r.Context(), Actor(r.Context()), r.PathValue("requestId")))
	})
	route("GET /self", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		return ok(svc.Self(r.Context()))
	})
	route("POST /self/publish", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		var in struct {
			ProjectionTTL int64 `json:"projectionTtl"`
		}
		if err := readJSON(r, &in); err != nil {
			return nil, 0, err
		}
		return ok(svc.Publish(r.Context(), Actor(r.Context()), in.ProjectionTTL))
	})
	route("GET /events", func(w http.ResponseWriter, r *http.Request) (any, int, error) {
		return ok(svc.Events(r.Context(), r.URL.Query().Get("exchangeId")))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, notFound("no such operator API: %s %s", r.Method, r.URL.Path))
	})
	return mux
}

// HandshakeRoutes receive the messages other exchanges send, mounted at base.
func HandshakeRoutes(svc *Service, base string) http.Handler {
	base = strings.TrimRight(base, "/")
	mux := http.NewServeMux()
	receive := func(path string, fn func(context.Context, []byte) error) {
		mux.HandleFunc("POST "+base+path, func(w http.ResponseWriter, r *http.Request) {
			r, cancel := detached(r)
			defer cancel()
			body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
			if err != nil || len(body) > maxBodyBytes {
				writeError(w, badRequest(errors.New("body unreadable or too large")))
				return
			}
			if err := fn(r.Context(), body); err != nil {
				writeError(w, err)
				return
			}
			writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
		})
	}
	receive("/request", svc.ReceiveRequest)
	receive("/accepted", svc.ReceiveAccepted)
	receive("/withdrawn", svc.ReceiveWithdrawn)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, notFound("not found"))
	})
	return mux
}

// newService builds a Service from module config. Settings:
//
//	signalsApiUrl, signalsSearchUrl, descriptorPath, requestTtl
//	tokenUrl, tokenClientId, clientSecretEnv (the Adapter's Keycloak token for
//	signals-search; all three or none). The client id is named apart from
//	"clientIds", the clients allowed to call the Operator APIs.
//
// subscriberId is this exchange's id and registryUrl its registry. The
// keyManager plugin (with the registry plugin it needs) signs messages.
func newService(ctx context.Context, mgr handler.PluginManager, cfg *handler.Config) (*Service, error) {
	s := cfg.Settings
	if cfg.SubscriberID == "" || cfg.RegistryURL == "" {
		return nil, errors.New("handshake: subscriberId and registryUrl are required")
	}
	for _, k := range []string{"signalsApiUrl", "signalsSearchUrl"} {
		if s[k] == "" {
			return nil, fmt.Errorf("handshake: settings.%s is required", k)
		}
	}
	ttl := 7 * 24 * time.Hour
	if v := s["requestTtl"]; v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("handshake: settings.requestTtl %q is not a positive duration", v)
		}
		ttl = d
	}
	keys, err := loadKeys(ctx, mgr, &cfg.Plugins)
	if err != nil {
		return nil, err
	}
	search, err := searchToken(s)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 15 * time.Second}
	return &Service{
		ExchangeID: cfg.SubscriberID,
		Registry:   &Registry{URL: cfg.RegistryURL},
		Fetcher:    &Fetcher{Client: client, DescriptorPath: s["descriptorPath"]},
		Signals: &Signals{
			APIURL: s["signalsApiUrl"], SearchURL: s["signalsSearchUrl"],
			SearchToken: search,
		},
		Keys:       keys,
		Sender:     client,
		RequestTTL: ttl,
	}, nil
}

// searchToken reads the token settings. Naming none leaves the purge without a
// credential (a stub signals-search); naming some but not all is a mistake.
func searchToken(s map[string]string) (TokenSource, error) {
	const clientSetting = "tokenClientId"
	settings := map[string]string{
		servicetoken.SettingTokenURL:     s[servicetoken.SettingTokenURL],
		servicetoken.SettingClientID:     s[clientSetting],
		servicetoken.SettingClientSecret: s[servicetoken.SettingClientSecret],
	}
	set := 0
	for _, v := range settings {
		if strings.TrimSpace(v) != "" {
			set++
		}
	}
	if set == 0 {
		return nil, nil
	}
	cfg, err := servicetoken.ConfigFrom(settings)
	if err != nil {
		return nil, fmt.Errorf("handshake: %w (settings %s, %s, %s)", err,
			servicetoken.SettingTokenURL, clientSetting, servicetoken.SettingClientSecret)
	}
	return servicetoken.New(cfg), nil
}

func loadKeys(ctx context.Context, mgr handler.PluginManager, p *handler.PluginCfg) (Keys, error) {
	if p.KeyManager == nil || p.Registry == nil {
		return nil, errors.New("handshake: the keyManager and registry plugins are required")
	}
	cache, err := handler.LoadPlugin(ctx, "Cache", p.Cache, mgr.Cache)
	if err != nil {
		return nil, err
	}
	registry, err := handler.LoadPlugin(ctx, "Registry", p.Registry, func(ctx context.Context, c *plugin.Config) (definition.RegistryLookup, error) {
		return mgr.Registry(ctx, cache, c)
	})
	if err != nil {
		return nil, err
	}
	return handler.LoadKeyManager(ctx, mgr, registry, p.KeyManager)
}

// newPublisher reads settings publishDir, name, operatorName, operatingProfile
// (comma-separated), baseUrl and descriptorPath. Without publishDir this
// Adapter does not publish, and /self answers 404.
func newPublisher(s map[string]string) *Publisher {
	if s["publishDir"] == "" {
		return nil
	}
	var profile []string
	for _, p := range strings.Split(s["operatingProfile"], ",") {
		if p = strings.TrimSpace(p); p != "" {
			profile = append(profile, p)
		}
	}
	return &Publisher{
		Name: s["name"], OperatorName: s["operatorName"], OperatingProfile: profile,
		BaseURL: s["baseUrl"], Dir: s["publishDir"], DescriptorPath: s["descriptorPath"],
	}
}

// defaultClientIDs are the clients allowed when settings.clientIds is unset:
// the aggregator-dpg API's service client (R2.10 D16).
const defaultClientIDs = "aggregator-dpg"

// newOperatorAuth reads settings issuer, jwksUrl and clientIds (comma-separated,
// default aggregator-dpg).
func newOperatorAuth(s map[string]string) (*OperatorAuth, error) {
	for _, k := range []string{"issuer", "jwksUrl"} {
		if s[k] == "" {
			return nil, fmt.Errorf("operatorApi: settings.%s is required", k)
		}
	}
	list := s["clientIds"]
	if list == "" {
		list = defaultClientIDs
	}
	var ids []string
	for _, id := range strings.Split(list, ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, errors.New("operatorApi: settings.clientIds names no client")
	}
	return &OperatorAuth{Issuer: s["issuer"], JWKSURL: s["jwksUrl"], ClientIDs: ids}, nil
}

func readJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		return badRequest(fmt.Errorf("body is not the expected JSON: %w", err))
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
	var e *Error
	if !errors.As(err, &e) {
		e = &Error{Status: http.StatusInternalServerError, Code: "INTERNAL", Message: err.Error()}
	}
	body := map[string]any{"error": e.Code, "message": e.Message}
	if len(e.Problems) > 0 {
		body["errors"] = e.Problems
	}
	if len(e.Packs) > 0 {
		body["packs"] = e.Packs
	}
	writeJSON(w, e.Status, body)
}
