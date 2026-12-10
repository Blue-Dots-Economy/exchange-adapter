// Package exchangesync answers another exchange's sync discover from this
// exchange's signals-search.
//
// It runs on the receiver after validateSign and checkCrossNetworkRequester, so
// the sender is known and the schema pack it names is one its agreement covers.
// The message between exchanges is already a signals-search sync request, so
// nothing is translated: the step builds signals-search's context from the
// checked pack, calls /v2/discover with the Adapter's key (which makes
// signals-search answer with this exchange's own shareable records) and returns
// signals-search's message unchanged for signAck to sign.
package exchangesync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/log"
	"github.com/beckn-one/beckn-onix/pkg/model"
)

const (
	discoverAction   = "discover"
	answerAction     = "on_discover"
	discoverPath     = "/v2/discover"
	apiKeyHeader     = "x-api-key"
	defaultTimeout   = 10 * time.Second
	maxResponseBytes = 10 << 20
)

// Config is the step's settings, read from the plugin config map.
type Config struct {
	SignalsSearchURL string        // base URL of this exchange's signals-search
	APIKey           string        // the Adapter's signals-search key
	Timeout          time.Duration // one call to signals-search
}

// ConfigFrom reads the plugin config. The key is taken from the environment
// variable the config names, so it never sits in a config file.
func ConfigFrom(config map[string]string) (Config, error) {
	cfg := Config{
		SignalsSearchURL: strings.TrimRight(strings.TrimSpace(config["signalsSearchUrl"]), "/"),
		Timeout:          defaultTimeout,
	}
	if cfg.SignalsSearchURL == "" {
		return Config{}, errors.New("exchangeSync: config \"signalsSearchUrl\" is required")
	}
	if parsed, err := url.Parse(cfg.SignalsSearchURL); err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return Config{}, fmt.Errorf("exchangeSync: signalsSearchUrl %q is not an address", cfg.SignalsSearchURL)
	}
	env := strings.TrimSpace(config["signalsSearchApiKeyEnv"])
	if env == "" {
		return Config{}, errors.New("exchangeSync: config \"signalsSearchApiKeyEnv\" is required")
	}
	cfg.APIKey = strings.TrimSpace(os.Getenv(env))
	if cfg.APIKey == "" {
		return Config{}, fmt.Errorf("exchangeSync: environment variable %s is empty", env)
	}
	if raw := strings.TrimSpace(config["timeoutSeconds"]); raw != "" {
		var seconds int
		if _, err := fmt.Sscan(raw, &seconds); err != nil || seconds <= 0 {
			return Config{}, fmt.Errorf("exchangeSync: timeoutSeconds %q is not a positive number", raw)
		}
		cfg.Timeout = time.Duration(seconds) * time.Second
	}
	return cfg, nil
}

// Step answers sync discovers.
type Step struct {
	cfg    Config
	client *http.Client
}

// New builds the step.
func New(cfg Config) *Step {
	return &Step{cfg: cfg, client: &http.Client{Timeout: cfg.Timeout}}
}

// request is the part of the incoming message the step reads.
type request struct {
	Context map[string]any `json:"context"`
	Message struct {
		Intent     json.RawMessage `json:"intent"`
		Pagination json.RawMessage `json:"pagination"`
	} `json:"message"`
}

// Run answers a discover and leaves every other action to later steps.
func (s *Step) Run(ctx *model.StepContext) error {
	var in request
	if err := json.Unmarshal(ctx.Body, &in); err != nil {
		return model.NewBadReqErr("", fmt.Errorf("the message is not JSON: %w", err))
	}
	if action, _ := in.Context["action"].(string); action != discoverAction {
		return nil
	}

	scope, err := scopeOf(in.Context["schemaContext"])
	if err != nil {
		return model.NewBadReqErr("", err)
	}
	messageID, _ := in.Context["messageId"].(string)

	body, err := searchBody(messageID, scope, in.Message.Intent, in.Message.Pagination)
	if err != nil {
		return err
	}
	answer, err := s.search(ctx, body)
	if err != nil {
		log.Errorf(ctx, err, "exchangeSync: signals-search did not answer a sync")
		return model.NewCodedErr(http.StatusBadGateway, "NET_DOWNSTREAM_UNAVAILABLE",
			errors.New("this exchange could not read its records"))
	}

	out, err := json.Marshal(map[string]any{
		"context": answerContext(in.Context),
		"message": answer,
	})
	if err != nil {
		return fmt.Errorf("exchangeSync: building the answer: %w", err)
	}
	ctx.ResponseBody = out
	log.Infof(ctx, "exchangeSync: answered a sync for %s/%s/%s", scope.Network, scope.Domain, scope.ItemType)
	return nil
}

// scopeOf reads the scope from the one schema pack the discover names. The
// item type never comes from the message, so a sync returns only what the
// requester's agreement covers.
func scopeOf(schemaContext any) (model.ItemScope, error) {
	list, _ := schemaContext.([]any)
	if len(list) != 1 {
		return model.ItemScope{}, fmt.Errorf("a sync names exactly one schema pack, this one names %d", len(list))
	}
	pack, _ := list[0].(string)
	scope, ok := model.ItemScopeOfPack(pack)
	if !ok {
		return model.ItemScope{}, fmt.Errorf("schema pack %q is not a Blue Dots pack (…/schemas/<network>/<domain>/<item_type>/…)", pack)
	}
	return scope, nil
}

// searchBody is the signals-search sync request. signals-search treats a
// discover called with the Adapter's key as a sync, so no purpose is sent.
func searchBody(messageID string, scope model.ItemScope, intent, pagination json.RawMessage) ([]byte, error) {
	if strings.TrimSpace(messageID) == "" {
		return nil, model.NewBadReqErr("", errors.New("context.messageId is missing"))
	}
	message := map[string]any{
		"intent": json.RawMessage(`{}`),
	}
	if len(intent) > 0 && string(intent) != "null" {
		message["intent"] = intent
	}
	if len(pagination) > 0 && string(pagination) != "null" {
		message["pagination"] = pagination
	}
	return json.Marshal(map[string]any{
		"context": map[string]any{
			"messageId": messageID,
			"networkId": scope.Network,
			"domain":    scope.Domain,
			"itemType":  scope.ItemType,
		},
		"message": message,
	})
}

// search calls signals-search and returns its message.
func (s *Step) search(ctx context.Context, body []byte) (json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.SignalsSearchURL+discoverPath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(apiKeyHeader, s.cfg.APIKey)

	res, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxResponseBytes {
		return nil, fmt.Errorf("answer larger than %d bytes", maxResponseBytes)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %s: %.300s", res.Status, raw)
	}
	var answer struct {
		Message json.RawMessage `json:"message"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil || len(answer.Message) == 0 {
		return nil, fmt.Errorf("answer has no message: %.300s", raw)
	}
	return answer.Message, nil
}

// answerContext is the request's context turned round: on_discover, from us to
// the sender, with the same transaction and message ids. Ids are swapped only
// when the request named them.
func answerContext(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	out["action"] = answerAction
	delete(out, "senderId")
	delete(out, "receiverId")
	if receiver, ok := in["receiverId"]; ok {
		out["senderId"] = receiver
	}
	if sender, ok := in["senderId"]; ok {
		out["receiverId"] = sender
	}
	out["timestamp"] = time.Now().UTC().Format(time.RFC3339)
	return out
}
