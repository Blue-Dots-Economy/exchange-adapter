package handshake

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/beckn-one/beckn-onix/pkg/log"
)

// ActorHeader names the person an allowed client acts for, recorded as the
// HandshakeEvent actor.
const ActorHeader = "x-exchange-actor"

const maxActorLength = 255

// OperatorAuth admits a request only with a Keycloak client-credentials token
// that this realm issued to a client on the allowed list, as signals-dpg checks
// the Adapter's token (R2.1–R2.3 A-3, A-5). The client authorises its own users;
// the person it acts for comes in ActorHeader.
type OperatorAuth struct {
	Issuer    string   // iss the token must carry
	JWKSURL   string   // where the realm's keys are read; may differ from Issuer inside a cluster
	ClientIDs []string // clients allowed to call, matched on azp or client_id
	Now       func() time.Time
	// Fetch reads the key set; jwk.Fetch unless a test sets it.
	Fetch func(ctx context.Context, url string) (jwk.Set, error)

	mu      sync.Mutex
	keys    jwk.Set
	fetched time.Time
}

type actorKey struct{}

// Actor is the Operator the request was made by, as the token names them.
func Actor(ctx context.Context) string {
	a, _ := ctx.Value(actorKey{}).(string)
	return a
}

const keysTTL = 5 * time.Minute

func (a *OperatorAuth) keySet(ctx context.Context, refresh bool) (jwk.Set, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.keys != nil && !refresh && time.Since(a.fetched) < keysTTL {
		return a.keys, nil
	}
	fetch := a.Fetch
	if fetch == nil {
		fetch = func(ctx context.Context, u string) (jwk.Set, error) { return jwk.Fetch(ctx, u) }
	}
	set, err := fetch(ctx, a.JWKSURL)
	if err != nil {
		if a.keys != nil {
			return a.keys, nil
		}
		return nil, err
	}
	a.keys, a.fetched = set, time.Now()
	return set, nil
}

// Middleware wraps next with the token and role check: 401 without a valid
// token, 403 without the role.
func (a *OperatorAuth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || strings.TrimSpace(raw) == "" {
			writeError(w, fail(http.StatusUnauthorized, "UNAUTHENTICATED", "a bearer token is required"))
			return
		}
		tok, err := a.parse(r.Context(), strings.TrimSpace(raw))
		if err != nil {
			log.Infof(r.Context(), "operator API: token refused: %v", err)
			writeError(w, fail(http.StatusUnauthorized, "UNAUTHENTICATED", "the token is not valid"))
			return
		}
		client := clientOf(tok)
		if !slices.Contains(a.ClientIDs, client) {
			writeError(w, fail(http.StatusForbidden, "FORBIDDEN", "client %q may not call the Operator APIs", client))
			return
		}
		actor := strings.TrimSpace(r.Header.Get(ActorHeader))
		if actor == "" || len(actor) > maxActorLength || strings.ContainsAny(actor, "\r\n") {
			actor = client
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), actorKey{}, actor)))
	})
}

func (a *OperatorAuth) parse(ctx context.Context, raw string) (jwt.Token, error) {
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	opts := func(set jwk.Set) []jwt.ParseOption {
		return []jwt.ParseOption{
			jwt.WithKeySet(set), jwt.WithValidate(true), jwt.WithIssuer(a.Issuer),
			jwt.WithClock(jwt.ClockFunc(now)), jwt.WithAcceptableSkew(30 * time.Second),
		}
	}
	set, err := a.keySet(ctx, false)
	if err != nil {
		return nil, err
	}
	tok, err := jwt.ParseString(raw, opts(set)...)
	if err == nil {
		return tok, nil
	}
	// The realm may have rotated its key since the set was read.
	if fresh, ferr := a.keySet(ctx, true); ferr == nil && fresh != set {
		return jwt.ParseString(raw, opts(fresh)...)
	}
	return nil, err
}

// clientOf is the client a token was issued to: azp, or client_id, which
// Keycloak sets on a client-credentials token.
func clientOf(tok jwt.Token) string {
	var client string
	if err := tok.Get("azp", &client); err == nil && client != "" {
		return client
	}
	_ = tok.Get("client_id", &client)
	return client
}
