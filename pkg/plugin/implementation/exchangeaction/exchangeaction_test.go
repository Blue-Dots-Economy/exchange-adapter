package exchangeaction

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
	"github.com/beckn-one/beckn-onix/pkg/log"
	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
	"github.com/redis/go-redis/v9"
	"gopkg.in/yaml.v3"
)

const actionID = "33333333-3333-3333-3333-333333333333"

const request = `{
  "action_type": "apply",
  "source_item": {"item_network": "exchange-a.local", "item_domain": "jobs", "item_type": "profile_1.0", "item_id": "11111111-1111-1111-1111-111111111111", "item_instance_url": "https://api.a.example"},
  "target_item": {"item_network": "blue_dot", "item_domain": "jobs", "item_type": "job_posting_2.0", "item_id": "22222222-2222-2222-2222-222222222222", "item_instance_url": "https://api.b.example"},
  "source_item_owner": "ref-1",
  "requirements_snapshot": {"cv": {"name": "PRIVATE-FIELD"}},
  "exchange_gate": {"channel": "self", "age": "adult", "guardian": "not_required"}
}`

func confirm(t *testing.T, transactionID string) []byte {
	t.Helper()
	req, err := actionmsg.ParseRequest([]byte(request))
	if err != nil {
		t.Fatal(err)
	}
	ctx := actionmsg.ConfirmContext("2.0.0", "exchange-a.local", "exchange-b.local", transactionID, "msg-1", time.Unix(0, 0))
	body, err := actionmsg.EncodeConfirm(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// fakeDpg is signals-dpg B's peer route.
type fakeDpg struct {
	mu      sync.Mutex
	srv     *httptest.Server
	status  int
	reply   string
	auths   []string
	bodies  []map[string]any
	hold    chan struct{} // when set, the call waits for it
	entered chan struct{}
	paths   []string
}

func newDpg(t *testing.T, status int, reply string) *fakeDpg {
	t.Helper()
	f := &fakeDpg{status: status, reply: reply}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		f.mu.Lock()
		f.auths = append(f.auths, r.Header.Get("Authorization")+"|"+r.Header.Get("x-api-key"))
		f.bodies = append(f.bodies, body)
		f.paths = append(f.paths, r.Method+" "+r.URL.Path)
		hold, entered, status, reply := f.hold, f.entered, f.status, f.reply
		f.mu.Unlock()
		if entered != nil {
			entered <- struct{}{}
		}
		if hold != nil {
			<-hold
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

type fakeToken struct {
	mu      sync.Mutex
	dropped int
	fail    error
}

func (f *fakeToken) Bearer(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return "Bearer tok" + strconv.Itoa(f.dropped), f.fail
}
func (f *fakeToken) Forget() { f.mu.Lock(); f.dropped++; f.mu.Unlock() }

// memLocker is a Locker in memory.
type memLocker struct {
	mu   sync.Mutex
	held map[string]bool
	keys []string
}

func (m *memLocker) Lock(_ context.Context, key string, _ time.Duration) (func(), bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.held == nil {
		m.held = map[string]bool{}
	}
	m.keys = append(m.keys, key)
	if m.held[key] {
		return nil, false, nil
	}
	m.held[key] = true
	return func() { m.mu.Lock(); delete(m.held, key); m.mu.Unlock() }, true, nil
}

func stepFor(f *fakeDpg, locker Locker, token TokenSource) *Step {
	return New(Config{SignalsDpgURL: f.srv.URL, Token: token, Locker: locker, LockTTL: time.Minute, Timeout: 2 * time.Second})
}

func run(s *Step, body []byte) (*model.StepContext, error) {
	ctx := &model.StepContext{Context: exchangeenvelope.MarkOpened(context.Background()), Body: body}
	return ctx, s.Run(ctx)
}

func answerOf(t *testing.T, ctx *model.StepContext) (map[string]any, map[string]any) {
	t.Helper()
	var out struct {
		Context map[string]any `json:"context"`
		Message map[string]any `json:"message"`
	}
	if err := json.Unmarshal(ctx.ResponseBody, &out); err != nil {
		t.Fatalf("answer is not JSON: %v (%q)", err, ctx.ResponseBody)
	}
	return out.Context, out.Message
}

const created = `{"action_id":"` + actionID + `","action_type":"apply","action_status":"created","update_count":0,"source_item_id":"s","target_item_id":"t"}`

func TestAConfirmIsPerformedOnSignalsDpgWithTheTokenAndAnswered(t *testing.T) {
	f := newDpg(t, http.StatusCreated, created)
	lock := &memLocker{}
	ctx, err := run(stepFor(f, lock, &fakeToken{}), confirm(t, actionID))
	if err != nil {
		t.Fatalf("Run() = %v", err)
	}

	if len(f.paths) != 1 || f.paths[0] != "POST /api/v1/network/action/perform" {
		t.Fatalf("signals-dpg calls = %v", f.paths)
	}
	if f.auths[0] != "Bearer tok0|" {
		t.Errorf("credentials sent = %q, want the Adapter's Bearer token and no x-api-key", f.auths[0])
	}
	sent := f.bodies[0]
	if sent["action_id"] != actionID || sent["action_type"] != "apply" || sent["source_item_owner"] != "ref-1" {
		t.Errorf("body sent = %v", sent)
	}
	if target := sent["target_item"].(map[string]any); target["item_network"] != "blue_dot" || target["item_type"] != "job_posting_2.0" {
		t.Errorf("target sent = %v", target)
	}
	if _, ok := sent["exchange_gate"]; !ok {
		t.Error("exchange_gate was not passed on")
	}
	if len(lock.keys) != 1 || lock.keys[0] != "exchange:action:lock:exchange-a.local:"+actionID {
		t.Errorf("lock keys = %v, want (sender, transactionId)", lock.keys)
	}
	if len(lock.held) != 0 {
		t.Errorf("locks still held: %v", lock.held)
	}

	answerCtx, message := answerOf(t, ctx)
	if answerCtx["action"] != "on_confirm" || answerCtx["senderId"] != "exchange-b.local" || answerCtx["receiverId"] != "exchange-a.local" ||
		answerCtx["transactionId"] != actionID || answerCtx["messageId"] != "msg-1" {
		t.Errorf("answer context = %v", answerCtx)
	}
	action, _ := message["action"].(map[string]any)
	if action["action_id"] != actionID || action["action_status"] != "created" || action["update_count"] != float64(0) {
		t.Errorf("answer message = %v", message)
	}
	if _, has := message["error"]; has {
		t.Errorf("answer carries an error: %v", message)
	}
}

func TestARepeatAnsweredWith200IsTheSameAnswer(t *testing.T) {
	f := newDpg(t, http.StatusOK, strings.Replace(created, `"update_count":0`, `"update_count":3`, 1))
	ctx, err := run(stepFor(f, &memLocker{}, &fakeToken{}), confirm(t, actionID))
	if err != nil {
		t.Fatal(err)
	}
	_, message := answerOf(t, ctx)
	if message["action"].(map[string]any)["update_count"] != float64(3) {
		t.Errorf("message = %v", message)
	}
}

func TestSignalsDpgRefusalsArePassedAsTheirCode(t *testing.T) {
	for status, code := range map[int]string{
		http.StatusConflict:            "ACTION_ID_CONFLICT",
		http.StatusUnprocessableEntity: "ACTION_LIMIT_REACHED",
		http.StatusBadRequest:          "MINOR_ACTION_CHANNEL_BLOCKED",
		http.StatusNotFound:            "TARGET_ITEM_NOT_FOUND",
	} {
		f := newDpg(t, status, `{"error":"`+code+`","message":"because"}`)
		ctx, err := run(stepFor(f, &memLocker{}, &fakeToken{}), confirm(t, actionID))
		if err != nil {
			t.Fatalf("%d: Run() = %v", status, err)
		}
		_, message := answerOf(t, ctx)
		e, _ := message["error"].(map[string]any)
		if e["code"] != code || e["message"] != "because" {
			t.Errorf("%d: message = %v, want signals-dpg's code and message", status, message)
		}
		if _, has := message["action"]; has {
			t.Errorf("%d: a refusal carries an action: %v", status, message)
		}
	}
}

func TestSignalsDpgFailureIsABadGatewayNack(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		reply  string
	}{
		"500":                  {http.StatusInternalServerError, `{"error":"X"}`},
		"503":                  {http.StatusServiceUnavailable, ``},
		"token not trusted":    {http.StatusUnauthorized, `{"error":"UNAUTHORIZED"}`},
		"forbidden":            {http.StatusForbidden, `{"error":"FORBIDDEN"}`},
		"unreadable 201":       {http.StatusCreated, `{"nothing":true}`},
		"refusal without code": {http.StatusBadRequest, `oops`},
	} {
		f := newDpg(t, tc.status, tc.reply)
		ctx, err := run(stepFor(f, &memLocker{}, &fakeToken{}), confirm(t, actionID))
		var coded *model.CodedErr
		if !errors.As(err, &coded) || coded.HTTPStatus() != http.StatusBadGateway || coded.Code != "NET_DOWNSTREAM_UNAVAILABLE" {
			t.Errorf("%s: err = %v, want 502 NET_DOWNSTREAM_UNAVAILABLE", name, err)
		}
		if len(ctx.ResponseBody) != 0 {
			t.Errorf("%s: an answer was set after a failure", name)
		}
	}
}

func TestUnreachableSignalsDpgAndNoTokenAreBadGatewayNacks(t *testing.T) {
	f := newDpg(t, http.StatusCreated, created)
	f.srv.Close()
	_, err := run(stepFor(f, &memLocker{}, &fakeToken{}), confirm(t, actionID))
	var coded *model.CodedErr
	if !errors.As(err, &coded) || coded.HTTPStatus() != http.StatusBadGateway {
		t.Errorf("unreachable: err = %v, want 502", err)
	}

	g := newDpg(t, http.StatusCreated, created)
	_, err = run(stepFor(g, &memLocker{}, &fakeToken{fail: errors.New("issuer down")}), confirm(t, actionID))
	if !errors.As(err, &coded) || coded.HTTPStatus() != http.StatusBadGateway {
		t.Errorf("no token: err = %v, want 502", err)
	}
	if len(g.paths) != 0 {
		t.Error("signals-dpg was called without a token")
	}
}

func TestARejectedTokenIsDroppedAndTheRequestRepeatedOnce(t *testing.T) {
	calls := 0
	var auths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		auths = append(auths, r.Header.Get("Authorization"))
		if calls == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(created))
	}))
	defer srv.Close()
	tok := &fakeToken{}
	s := New(Config{SignalsDpgURL: srv.URL, Token: tok, Locker: &memLocker{}, LockTTL: time.Minute, Timeout: time.Second})
	ctx, err := run(s, confirm(t, actionID))
	if err != nil || len(ctx.ResponseBody) == 0 {
		t.Fatalf("Run() = %v, want the repeat to succeed", err)
	}
	if tok.dropped != 1 || len(auths) != 2 || auths[0] == auths[1] {
		t.Errorf("dropped %d, sent %v", tok.dropped, auths)
	}
}

func TestAConfirmAlreadyInFlightIsNotPerformedTwice(t *testing.T) {
	f := newDpg(t, http.StatusCreated, created)
	f.hold, f.entered = make(chan struct{}), make(chan struct{}, 2)
	lock := &memLocker{}
	s := stepFor(f, lock, &fakeToken{})

	done := make(chan error, 1)
	go func() {
		_, err := run(s, confirm(t, actionID))
		done <- err
	}()
	<-f.entered // the first is inside signals-dpg

	ctx, err := run(s, confirm(t, actionID))
	var coded *model.CodedErr
	if !errors.As(err, &coded) || coded.HTTPStatus() != http.StatusConflict {
		t.Errorf("second request: err = %v, want a 409", err)
	}
	if len(ctx.ResponseBody) != 0 {
		t.Error("the second request was answered")
	}
	close(f.hold)
	if err := <-done; err != nil {
		t.Fatalf("first request: %v", err)
	}
	if len(f.paths) != 1 {
		t.Errorf("signals-dpg was called %d times for two concurrent requests, want 1", len(f.paths))
	}

	// Once the first is done the lock is free: a later repeat goes through (and
	// signals-dpg answers it with the stored action).
	if _, err := run(s, confirm(t, actionID)); err != nil {
		t.Errorf("a repeat after completion: %v", err)
	}
}

func TestTheLockIsPerSenderAndTransaction(t *testing.T) {
	f := newDpg(t, http.StatusCreated, created)
	f.hold, f.entered = make(chan struct{}), make(chan struct{}, 4)
	s := stepFor(f, &memLocker{}, &fakeToken{})
	other := "44444444-4444-4444-4444-444444444444"

	done := make(chan error, 1)
	go func() { _, err := run(s, confirm(t, actionID)); done <- err }()
	<-f.entered
	second := make(chan error, 1)
	go func() { _, err := run(s, confirm(t, other)); second <- err }()
	<-f.entered // a different transaction is not blocked
	close(f.hold)
	if err := <-done; err != nil {
		t.Error(err)
	}
	if err := <-second; err != nil {
		t.Error(err)
	}
}

func TestAnUnavailableLockIsABadGateway(t *testing.T) {
	f := newDpg(t, http.StatusCreated, created)
	_, err := run(stepFor(f, failingLocker{}, &fakeToken{}), confirm(t, actionID))
	var coded *model.CodedErr
	if !errors.As(err, &coded) || coded.HTTPStatus() != http.StatusBadGateway {
		t.Errorf("err = %v, want 502", err)
	}
	if len(f.paths) != 0 {
		t.Error("signals-dpg was called without the lock")
	}
}

type failingLocker struct{}

func (failingLocker) Lock(context.Context, string, time.Duration) (func(), bool, error) {
	return nil, false, errors.New("redis down")
}

func TestRedisLockerHoldsUntilReleasedAndOnlyReleasesItsOwn(t *testing.T) {
	mr := miniredis.RunT(t)
	l := NewLockerFor(redis.NewClient(&redis.Options{Addr: mr.Addr()}))
	ctx := context.Background()

	release, ok, err := l.Lock(ctx, "k", time.Minute)
	if err != nil || !ok {
		t.Fatalf("first Lock = %v, %v", ok, err)
	}
	if _, ok, _ := l.Lock(ctx, "k", time.Minute); ok {
		t.Error("a held lock was taken again")
	}
	release()
	if mr.Exists("k") {
		t.Error("release left the key")
	}
	release2, ok, _ := l.Lock(ctx, "k", time.Minute)
	if !ok {
		t.Fatal("a released lock was not free")
	}
	// A late release by the first holder must not free the second's lock.
	release()
	if !mr.Exists("k") {
		t.Error("a stale release freed another request's lock")
	}
	release2()

	// A lock expires by itself.
	if _, ok, _ := l.Lock(ctx, "k", time.Second); !ok {
		t.Fatal("lock not taken")
	}
	mr.FastForward(2 * time.Second)
	if _, ok, _ := l.Lock(ctx, "k", time.Minute); !ok {
		t.Error("an expired lock stayed held")
	}
}

func TestOtherActionsAreLeftToLaterSteps(t *testing.T) {
	f := newDpg(t, http.StatusCreated, created)
	ctx, err := run(stepFor(f, &memLocker{}, &fakeToken{}), []byte(`{"context":{"action":"discover","messageId":"m"},"message":{}}`))
	if err != nil || len(ctx.ResponseBody) != 0 || len(f.paths) != 0 {
		t.Errorf("discover: err %v, answered %q, calls %v; want untouched", err, ctx.ResponseBody, f.paths)
	}
}

func TestMalformedConfirmsAreBadRequests(t *testing.T) {
	f := newDpg(t, http.StatusCreated, created)
	s := stepFor(f, &memLocker{}, &fakeToken{})
	good := string(confirm(t, actionID))
	for name, body := range map[string]string{
		"not json":             `x`,
		"no action":            `{"context":{"action":"confirm","senderId":"a","transactionId":"` + actionID + `","messageId":"m"},"message":{}}`,
		"no sender":            strings.Replace(good, `"senderId":"exchange-a.local"`, `"senderId":""`, 1),
		"transaction not uuid": strings.Replace(good, actionID, "not-a-uuid", 1),
		"no message id":        strings.Replace(good, `"messageId":"msg-1",`, ``, 1),
	} {
		_, err := run(s, []byte(body))
		var coded *model.CodedErr
		if !errors.As(err, &coded) || coded.HTTPStatus() != http.StatusBadRequest {
			t.Errorf("%s: err = %v, want a 400", name, err)
		}
	}
	if len(f.paths) != 0 {
		t.Error("signals-dpg was called for a malformed confirm")
	}
}

// TestNoBodyOrTokenIsLogged runs the step at debug level with the log going to
// a file, and checks nothing from a request or answer body, and no token, is in
// it. The logger initialises once per process, so this is the only test here
// that does.
func TestNoBodyOrTokenIsLogged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "adapter.log")
	var lc log.Config
	if err := yaml.Unmarshal([]byte("level: debug\ndestinations:\n  - type: file\n    config:\n      path: "+path+"\n"), &lc); err != nil {
		t.Fatal(err)
	}
	if err := log.InitLogger(lc); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		status int
		reply  string
	}{
		{http.StatusCreated, created},
		{http.StatusBadRequest, `{"error":"INVALID_ACTION_REQUEST","message":"PRIVATE-FIELD is wrong"}`},
		{http.StatusInternalServerError, `PRIVATE-FIELD in the body`},
	} {
		f := newDpg(t, tc.status, tc.reply)
		_, _ = run(stepFor(f, &memLocker{}, &fakeToken{}), confirm(t, actionID))
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		t.Fatalf("log file: %v (%d bytes); the step logged nothing to check", err, len(raw))
	}
	for _, secret := range []string{"PRIVATE-FIELD", "Bearer", "tok0", "ref-1", "requirements_snapshot"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("the log contains %q:\n%s", secret, raw)
		}
	}
}

func TestConfigFrom(t *testing.T) {
	mr := miniredis.RunT(t)
	t.Setenv("EXCHANGE_ACTION_SECRET", "s")
	good := map[string]string{
		"signalsDpgUrl": "http://signals-api:2742/", "redisAddr": mr.Addr(), "adapterUrl": "http://127.0.0.1:8081",
		"tokenUrl": "http://kc:8080/realms/r/protocol/openid-connect/token", "clientId": "exchange-adapter", "clientSecretEnv": "EXCHANGE_ACTION_SECRET",
		"timeoutSeconds": "4",
	}
	cfg, err := ConfigFrom(good)
	if err != nil || cfg.SignalsDpgURL != "http://signals-api:2742" || cfg.Timeout != 4*time.Second || cfg.Token == nil || cfg.Locker == nil {
		t.Fatalf("ConfigFrom() = %+v, %v", cfg, err)
	}
	for _, drop := range []string{"signalsDpgUrl", "adapterUrl", "redisAddr", "tokenUrl", "clientId", "clientSecretEnv"} {
		bad := map[string]string{}
		for k, v := range good {
			if k != drop {
				bad[k] = v
			}
		}
		if _, err := ConfigFrom(bad); err == nil {
			t.Errorf("no %s accepted", drop)
		}
	}
	bad := map[string]string{}
	for k, v := range good {
		bad[k] = v
	}
	bad["timeoutSeconds"] = "-1"
	if _, err := ConfigFrom(bad); err == nil {
		t.Error("a negative timeout accepted")
	}
}
