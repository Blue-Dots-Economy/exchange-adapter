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

// OperatorAuth admits a request only with a Keycloak access token that this
// realm issued, for the console's client, carrying the Operator role.
type OperatorAuth struct {
	Issuer   string // iss the token must carry
	JWKSURL  string // where the realm's keys are read; may differ from Issuer inside a cluster
	ClientID string // azp the token must carry
	Role     string // realm role required
	Now      func() time.Time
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
		var azp string
		_ = tok.Get("azp", &azp)
		if azp != a.ClientID {
			writeError(w, fail(http.StatusUnauthorized, "UNAUTHENTICATED", "the token was not issued to %s", a.ClientID))
			return
		}
		if !slices.Contains(realmRoles(tok), a.Role) {
			writeError(w, fail(http.StatusForbidden, "FORBIDDEN", "the %s role is required", a.Role))
			return
		}
		actor := ""
		_ = tok.Get("preferred_username", &actor)
		if actor == "" {
			actor, _ = tok.Subject()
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

func realmRoles(tok jwt.Token) []string {
	var access map[string]any
	if err := tok.Get("realm_access", &access); err != nil {
		return nil
	}
	return stringsOf(access["roles"])
}
