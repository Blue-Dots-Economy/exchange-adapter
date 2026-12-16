package exchangesync

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

const jobPack = "https://exchange-b.local/schemas/blue_dot/provider/job_posting_1.0/context.jsonld"

func discoverFrom(schemaContext []string, message string) []byte {
	ctx := map[string]any{
		"action": "discover", "version": "2.0.0",
		"senderId": "exchange-a.local", "receiverId": "exchange-b.local",
		"messageId": "m-1", "transactionId": "t-1",
	}
	if schemaContext != nil {
		ctx["schemaContext"] = schemaContext
	}
	body, _ := json.Marshal(map[string]any{"context": ctx, "message": json.RawMessage(message)})
	return body
}

// fakeSearch records the request the discover index received and answers with reply.
type fakeSearch struct {
	got    map[string]any
	key    string
	path   string
	status int
	reply  string
	srv    *httptest.Server
}

func newFakeSearch(t *testing.T, status int, reply string) *fakeSearch {
	t.Helper()
	f := &fakeSearch{status: status, reply: reply}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.key, f.path = r.Header.Get("x-api-key"), r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &f.got)
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(f.reply))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func stepFor(f *fakeSearch) *Step {
	return New(Config{DiscoverIndexURL: f.srv.URL, APIKey: "adapter-key", Timeout: 2 * time.Second})
}

func run(s *Step, body []byte) (*model.StepContext, error) {
	ctx := &model.StepContext{Context: context.Background(), Body: body}
	return ctx, s.Run(ctx)
}

const syncAnswer = `{"context":{"messageId":"m-1"},"message":{"items":[{"item_id":"b1","item_type":"job_posting_1.0"}],"meta":{"total":1,"limit":100,"offset":0}}}`

func TestASyncDiscoverIsAnsweredFromTheDiscoverIndex(t *testing.T) {
	f := newFakeSearch(t, http.StatusOK, syncAnswer)
	ctx, err := run(stepFor(f), discoverFrom([]string{jobPack},
		`{"intent":{},"pagination":{"limit":100,"offset":200},"scope":{"purpose":"user"}}`))
	if err != nil {
		t.Fatalf("Run() returned an unexpected error: %v", err)
	}

	if f.path != "/v2/discover" || f.key != "adapter-key" {
		t.Errorf("called %s with key %q, want /v2/discover with the Adapter key", f.path, f.key)
	}
	sent := f.got["context"].(map[string]any)
	want := map[string]any{"messageId": "m-1", "networkId": "blue_dot", "domain": "provider", "itemType": "job_posting_1.0"}
	for k, v := range want {
		if sent[k] != v {
			t.Errorf("the discover index context.%s = %v, want %v", k, sent[k], v)
		}
	}
	message := f.got["message"].(map[string]any)
	if _, sent := message["scope"]; sent {
		t.Errorf("scope = %v, want none: the Adapter key makes it a sync", message["scope"])
	}
	if page := message["pagination"].(map[string]any); page["offset"] != float64(200) || page["limit"] != float64(100) {
		t.Errorf("pagination = %v, want the sender's page", page)
	}

	var answer struct {
		Context map[string]any  `json:"context"`
		Message json.RawMessage `json:"message"`
	}
	if err := json.Unmarshal(ctx.ResponseBody, &answer); err != nil {
		t.Fatalf("answer is not JSON: %v", err)
	}
	if answer.Context["action"] != "on_discover" || answer.Context["senderId"] != "exchange-b.local" ||
		answer.Context["receiverId"] != "exchange-a.local" || answer.Context["transactionId"] != "t-1" {
		t.Errorf("answer context = %v, want on_discover from B to A in the same transaction", answer.Context)
	}
	if string(answer.Message) != `{"items":[{"item_id":"b1","item_type":"job_posting_1.0"}],"meta":{"total":1,"limit":100,"offset":0}}` {
		t.Errorf("answer message = %s, want the discover index's message unchanged", answer.Message)
	}
}

func TestOtherActionsAreLeftToLaterSteps(t *testing.T) {
	f := newFakeSearch(t, http.StatusOK, syncAnswer)
	body := []byte(`{"context":{"action":"confirm","messageId":"m-1"},"message":{}}`)
	ctx, err := run(stepFor(f), body)
	if err != nil || len(ctx.ResponseBody) != 0 || f.path != "" {
		t.Errorf("confirm: err %v, answered %q, called %q; want untouched", err, ctx.ResponseBody, f.path)
	}
}

func TestASyncMustNameExactlyOneScopedPack(t *testing.T) {
	for name, packs := range map[string][]string{
		"none":       nil,
		"two":        {jobPack, "https://exchange-b.local/schemas/blue_dot/seeker/profile_1.0/context.jsonld"},
		"not scoped": {"https://openagrinet.github.io/network-specs/schema/WeatherObservation/v0.1/context.jsonld"},
		"too short":  {"https://exchange-b.local/schemas/blue_dot/provider"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeSearch(t, http.StatusOK, syncAnswer)
			_, err := run(stepFor(f), discoverFrom(packs, `{"intent":{}}`))
			var coded *model.CodedErr
			if !errors.As(err, &coded) || coded.HTTPStatus() != http.StatusBadRequest {
				t.Errorf("err = %v, want a 400", err)
			}
			if f.path != "" {
				t.Error("the discover index was called for a refused sync")
			}
		})
	}
}

func TestTheSyncIsAskedForWithoutTheSendersIntent(t *testing.T) {
	f := newFakeSearch(t, http.StatusOK, syncAnswer)
	if _, err := run(stepFor(f), discoverFrom([]string{jobPack},
		`{"intent":{"textSearch":"nurse","exchangeScope":"other"},"pagination":{"limit":10,"offset":0}}`)); err != nil {
		t.Fatalf("Run() returned an unexpected error: %v", err)
	}
	message := f.got["message"].(map[string]any)
	if message["sync"] != true {
		t.Errorf("message.sync = %v, want true", message["sync"])
	}
	if intent, _ := message["intent"].(map[string]any); len(intent) != 0 {
		t.Errorf("intent = %v, want {}: the sender's intent is never passed on", message["intent"])
	}
}

func TestASearchAnswerIsNeverPassedOn(t *testing.T) {
	for name, reply := range map[string]string{
		"search meta":   `{"message":{"items":[],"meta":{"total":0,"limit":10,"offset":0,"sort_applied":"newest"}}}`,
		"record owners": `{"message":{"items":[{"item_id":"b1","created_by":"usr_9"}],"meta":{"total":1,"limit":10,"offset":0}}}`,
		"not a page":    `{"message":{"hello":"world"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeSearch(t, http.StatusOK, reply)
			ctx, err := run(stepFor(f), discoverFrom([]string{jobPack}, `{"intent":{}}`))
			var coded *model.CodedErr
			if !errors.As(err, &coded) || coded.HTTPStatus() != http.StatusBadGateway {
				t.Fatalf("err = %v, want a 502", err)
			}
			if len(ctx.ResponseBody) != 0 {
				t.Errorf("answer = %s, want none", ctx.ResponseBody)
			}
		})
	}
}

func TestADiscoverIndexFailureIsABadGateway(t *testing.T) {
	f := newFakeSearch(t, http.StatusForbidden, `{"error":"FORBIDDEN"}`)
	ctx, err := run(stepFor(f), discoverFrom([]string{jobPack}, `{"intent":{}}`))
	var coded *model.CodedErr
	if !errors.As(err, &coded) || coded.HTTPStatus() != http.StatusBadGateway {
		t.Fatalf("err = %v, want a 502", err)
	}
	if len(ctx.ResponseBody) != 0 {
		t.Error("an answer was set after a failure")
	}
}

func TestPacksReadAsTheirScope(t *testing.T) {
	got, err := scopeOf([]any{"https://b/x/schemas/blue_dot/seeker/profile_1.0/attributes.yaml"})
	if err != nil || got != (model.ItemScope{Network: "blue_dot", Domain: "seeker", ItemType: "profile_1.0"}) {
		t.Errorf("scopeOf() = %v, %v", got, err)
	}
}

func TestConfigNeedsAnAddressAndAKey(t *testing.T) {
	t.Setenv("SYNC_TEST_KEY", "k")
	if _, err := ConfigFrom(map[string]string{"discoverIndexApiKeyEnv": "SYNC_TEST_KEY"}); err == nil {
		t.Error("no discoverIndexUrl accepted")
	}
	if _, err := ConfigFrom(map[string]string{"discoverIndexUrl": "http://s:3000"}); err == nil {
		t.Error("no discoverIndexApiKeyEnv accepted")
	}
	if _, err := ConfigFrom(map[string]string{"discoverIndexUrl": "http://s:3000", "discoverIndexApiKeyEnv": "SYNC_TEST_UNSET"}); err == nil {
		t.Error("an empty key accepted")
	}
	cfg, err := ConfigFrom(map[string]string{"discoverIndexUrl": "http://s:3000/", "discoverIndexApiKeyEnv": "SYNC_TEST_KEY", "timeoutSeconds": "3"})
	if err != nil || cfg.DiscoverIndexURL != "http://s:3000" || cfg.APIKey != "k" || cfg.Timeout != 3*time.Second {
		t.Errorf("ConfigFrom() = %+v, %v", cfg, err)
	}
}

func TestAnAnswerNamesNoIdTheRequestDidNot(t *testing.T) {
	got := answerContext(map[string]any{"action": "discover", "bapId": "a", "bppId": "b"})
	if _, named := got["senderId"]; named {
		t.Errorf("answer context = %v, want no senderId when the request had none", got)
	}
	if got["action"] != "on_discover" || got["bapId"] != "a" {
		t.Errorf("answer context = %v", got)
	}
}
