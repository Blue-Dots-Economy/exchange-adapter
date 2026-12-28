// Package exchangeaction answers another exchange's action messages: a confirm,
// an action on one of this exchange's records asked for by a user of the other
// exchange (R2.1, W2), and the messages of R2.5: on_status, update and cancel
// (peermessages.go, W13).
//
// It runs on the receiver after validateSign, openAction, checkCrossNetworkRequester
// and exchangeSync, so the sender is known, its agreement covers the target's
// pack and the action comes from the sender's own records, and message.action
// has been decrypted (C120); a step that finds it was not refuses the message.
// For a confirm the step takes the
// request out of message.action, locks (sender, transactionId) while it works,
// hands the request to signals-dpg's peer route with the Adapter's Keycloak
// token, and sets signals-dpg's answer as the on_confirm for signAck to sign:
// the action it holds, or the code it refused with. A signals-dpg that cannot
// be reached, or that fails, is a NACK the sender reads as "no answer".
//
// No request body, answer body or token is ever logged: the request carries
// the acting user's private fields.
package exchangeaction

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
	"github.com/beckn-one/beckn-onix/pkg/exchange/servicetoken"
	"github.com/beckn-one/beckn-onix/pkg/log"
	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	peerActionPath   = "/api/v1/network/action/perform"
	defaultTimeout   = 15 * time.Second
	defaultLockTTL   = 60 * time.Second
	maxResponseBytes = 1 << 20
	lockKeyPrefix    = "exchange:action:lock:"

	codeDownstreamUnavailable = "NET_DOWNSTREAM_UNAVAILABLE"
	codeRequestInProgress     = "NET_REQUEST_IN_PROGRESS"
)

// TokenSource is the Adapter's Keycloak token for signals-dpg (A-1): one
// cached client-credentials token, replaced before it expires.
type TokenSource interface {
	Bearer(ctx context.Context) (string, error)
	// Forget drops the held token, after signals-dpg rejected it.
	Forget()
}

// Locker takes a lock that expires by itself, so a crashed Adapter cannot
// hold one forever.
type Locker interface {
	// Lock returns a release function, or ok=false when the lock is held.
	Lock(ctx context.Context, key string, ttl time.Duration) (release func(), ok bool, err error)
}

// Config is the step's settings, read from the plugin config map.
type Config struct {
	SignalsDpgURL string        // base URL of this exchange's signals-dpg
	AdapterURL    string        // this Adapter's own address, for the contact hand-over (W13)
	Token         TokenSource   // the Adapter's token for signals-dpg
	Locker        Locker        // in-flight requests, by sender and transaction
	LockTTL       time.Duration // longest a lock is held
	Timeout       time.Duration // one call to signals-dpg
}

// ConfigFrom reads the plugin config: signalsDpgUrl, adapterUrl (this Adapter's
// own address, where the action entry takes the contact to send on), the token settings
// (tokenUrl, clientId, clientSecretEnv), redisAddr for the lock, and
// optionally timeoutSeconds. The password for Redis is REDIS_PASSWORD, as for
// the cache plugin.
func ConfigFrom(config map[string]string) (Config, error) {
	cfg := Config{
		SignalsDpgURL: strings.TrimRight(strings.TrimSpace(config["signalsDpgUrl"]), "/"),
		Timeout:       defaultTimeout,
		LockTTL:       defaultLockTTL,
	}
	cfg.AdapterURL = strings.TrimRight(strings.TrimSpace(config["adapterUrl"]), "/")
	if cfg.SignalsDpgURL == "" {
		return Config{}, errors.New("exchangeAction: config \"signalsDpgUrl\" is required")
	}
	if parsed, err := url.Parse(cfg.AdapterURL); err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return Config{}, fmt.Errorf("exchangeAction: config \"adapterUrl\" %q is not an address", cfg.AdapterURL)
	}
	if parsed, err := url.Parse(cfg.SignalsDpgURL); err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return Config{}, fmt.Errorf("exchangeAction: signalsDpgUrl %q is not an address", cfg.SignalsDpgURL)
	}
	tokenCfg, err := servicetoken.ConfigFrom(config)
	if err != nil {
		return Config{}, fmt.Errorf("exchangeAction: %w", err)
	}
	cfg.Token = servicetoken.New(tokenCfg)
	addr := strings.TrimSpace(config["redisAddr"])
	if addr == "" {
		return Config{}, errors.New("exchangeAction: config \"redisAddr\" is required")
	}
	cfg.Locker = NewRedisLocker(addr)
	if raw := strings.TrimSpace(config["timeoutSeconds"]); raw != "" {
		var seconds int
		if _, err := fmt.Sscan(raw, &seconds); err != nil || seconds <= 0 {
			return Config{}, fmt.Errorf("exchangeAction: timeoutSeconds %q is not a positive number", raw)
		}
		cfg.Timeout = time.Duration(seconds) * time.Second
	}
	return cfg, nil
}

// Step answers confirms.
type Step struct {
	cfg    Config
	client *http.Client
	now    func() time.Time
}

// New builds the step.
func New(cfg Config) *Step {
	return &Step{cfg: cfg, client: &http.Client{Timeout: cfg.Timeout}, now: time.Now}
}

// Run answers a confirm and leaves every other action to later steps.
func (s *Step) Run(ctx *model.StepContext) error {
	var head struct {
		Context map[string]any `json:"context"`
	}
	if err := json.Unmarshal(ctx.Body, &head); err != nil {
		return model.NewBadReqErr("", errors.New("the message is not JSON"))
	}
	switch action, _ := head.Context["action"].(string); action {
	case actionmsg.ActionConfirm:
	case actionmsg.ActionOnStatus, actionmsg.ActionUpdate, actionmsg.ActionCancel:
		return s.runPeerMessage(ctx, action)
	default:
		return nil
	}
	if !exchangeenvelope.Opened(ctx) {
		return notOpened()
	}

	becknContext, request, err := actionmsg.DecodeConfirm(ctx.Body)
	if err != nil {
		return model.NewBadReqErr("", err)
	}
	sender := model.ResolveCallerID(becknContext, model.RoleBPP)
	if sender == "" {
		return model.NewBadReqErr("", errors.New("context.senderId is missing"))
	}
	transactionID, _ := becknContext["transactionId"].(string)
	if _, err := uuid.Parse(transactionID); err != nil {
		return model.NewBadReqErr("", errors.New("context.transactionId is not the action's id (a UUID)"))
	}
	if _, ok := becknContext["messageId"].(string); !ok {
		return model.NewBadReqErr("", errors.New("context.messageId is missing"))
	}

	// One request in flight per (sender, transaction): signals-dpg answers a
	// repeat with the stored action, but two at once would race it.
	release, held, err := s.cfg.Locker.Lock(ctx, lockKeyPrefix+sender+":"+transactionID, s.cfg.LockTTL)
	if err != nil {
		log.Errorf(ctx, err, "exchangeAction: the lock for %s could not be taken", sender)
		return downstreamUnavailable("this exchange could not take the request")
	}
	if !held {
		log.Infof(ctx, "exchangeAction: a confirm from %s is already being handled", sender)
		return model.NewCodedErr(http.StatusConflict, codeRequestInProgress,
			errors.New("this request is already being handled"))
	}
	defer release()

	result, err := s.perform(ctx, request.WithActionID(transactionID))
	if err != nil {
		log.Errorf(ctx, err, "exchangeAction: signals-dpg did not take an action from %s", sender)
		return downstreamUnavailable("this exchange could not take the action")
	}

	out, err := actionmsg.EncodeOnConfirm(actionmsg.OnConfirmContext(becknContext, s.now()), result)
	if err != nil {
		return fmt.Errorf("exchangeAction: building the answer: %w", err)
	}
	ctx.ResponseBody = out
	if result.Error != nil {
		log.Infof(ctx, "exchangeAction: refused an action from %s: %s", sender, result.Error.Code)
	} else {
		log.Infof(ctx, "exchangeAction: took an action from %s (%s)", sender, result.ActionStatus)
	}
	return nil
}

func downstreamUnavailable(message string) error {
	return model.NewCodedErr(http.StatusBadGateway, codeDownstreamUnavailable, errors.New(message))
}

// perform calls signals-dpg's peer route and reads its answer. The error is
// for anything the sender should hear as "no answer": signals-dpg down, failing
// or not trusting the Adapter's token, or an answer that is not one of its.
func (s *Step) perform(ctx context.Context, request actionmsg.Request) (actionmsg.Result, error) {
	body, err := request.JSON()
	if err != nil {
		return actionmsg.Result{}, err
	}
	status, raw, err := s.post(ctx, body)
	if err != nil {
		return actionmsg.Result{}, err
	}
	switch {
	case status == http.StatusOK || status == http.StatusCreated:
		var done struct {
			ActionID     string `json:"action_id"`
			ActionStatus string `json:"action_status"`
			UpdateCount  *int   `json:"update_count"`
		}
		if err := json.Unmarshal(raw, &done); err != nil || done.ActionID == "" || done.ActionStatus == "" || done.UpdateCount == nil {
			return actionmsg.Result{}, fmt.Errorf("signals-dpg answered %d with an action that is not readable", status)
		}
		return actionmsg.Result{ActionID: done.ActionID, ActionStatus: done.ActionStatus, UpdateCount: *done.UpdateCount}, nil
	case status == http.StatusUnauthorized || status == http.StatusForbidden || status >= 500:
		// Not the sender's doing: this exchange's own token or service.
		return actionmsg.Result{}, fmt.Errorf("signals-dpg answered %d", status)
	case status >= 400:
		var refused struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(raw, &refused); err != nil || refused.Error == "" {
			return actionmsg.Result{}, fmt.Errorf("signals-dpg answered %d with no error code", status)
		}
		return actionmsg.Result{Error: &actionmsg.Error{Code: refused.Error, Message: refused.Message}}, nil
	}
	return actionmsg.Result{}, fmt.Errorf("signals-dpg answered %d", status)
}

// post sends the request with the Adapter's token. A 401 means signals-dpg
// does not trust the token held (rotated, or revoked): it is dropped and the
// request sent once more with a fresh one. The same action_id makes that safe.
func (s *Step) post(ctx context.Context, body []byte) (int, []byte, error) {
	return s.postTo(ctx, peerActionPath, body)
}

// postTo is post to another signals-dpg path.
func (s *Step) postTo(ctx context.Context, path string, body []byte) (int, []byte, error) {
	for attempt := 0; ; attempt++ {
		bearer, err := s.cfg.Token.Bearer(ctx)
		if err != nil {
			return 0, nil, fmt.Errorf("no token for signals-dpg: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.SignalsDpgURL+path, bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", bearer)
		res, err := s.client.Do(req)
		if err != nil {
			return 0, nil, fmt.Errorf("signals-dpg could not be reached: %w", err)
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
		_ = res.Body.Close()
		if err != nil {
			return 0, nil, fmt.Errorf("signals-dpg's answer could not be read: %w", err)
		}
		if len(raw) > maxResponseBytes {
			return 0, nil, fmt.Errorf("signals-dpg's answer is larger than %d bytes", maxResponseBytes)
		}
		if res.StatusCode == http.StatusUnauthorized && attempt == 0 {
			s.cfg.Token.Forget()
			continue
		}
		return res.StatusCode, raw, nil
	}
}

// redisLocker takes locks in the exchange's Redis.
type redisLocker struct{ client *redis.Client }

// NewRedisLocker locks in the Redis at addr; the password is REDIS_PASSWORD,
// as for the cache plugin.
func NewRedisLocker(addr string) Locker {
	return NewLockerFor(redis.NewClient(&redis.Options{Addr: addr, Password: os.Getenv("REDIS_PASSWORD")}))
}

// NewLockerFor locks through an existing Redis client.
func NewLockerFor(client *redis.Client) Locker { return &redisLocker{client: client} }

// releaseScript deletes the lock only while it is still ours: one that expired
// and was taken by another request must not be released by the first.
var releaseScript = redis.NewScript(`
if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) end
return 0`)

// Close releases the connection.
func (l *redisLocker) Close() error { return l.client.Close() }

func (l *redisLocker) Lock(ctx context.Context, key string, ttl time.Duration) (func(), bool, error) {
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return nil, false, err
	}
	value := hex.EncodeToString(token)
	ok, err := l.client.SetNX(ctx, key, value, ttl).Result()
	if err != nil || !ok {
		return nil, false, err
	}
	return func() {
		// Not the request's context: it may be over by now.
		bg, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = releaseScript.Run(bg, l.client, []string{key}, value).Err()
	}, true, nil
}
