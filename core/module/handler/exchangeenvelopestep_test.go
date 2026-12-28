package handler

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
)

type envKeys struct{ private, public string }

func newEnvKeys(t *testing.T) envKeys {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return envKeys{
		private: base64.StdEncoding.EncodeToString(k.Bytes()),
		public:  base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()),
	}
}

type fakeKeyManager struct {
	keyset *model.Keyset
	err    error
}

func (f fakeKeyManager) GenerateKeyset() (*model.Keyset, error) { return nil, nil }
func (f fakeKeyManager) InsertKeyset(context.Context, string, *model.Keyset) error {
	return nil
}
func (f fakeKeyManager) Keyset(context.Context, string) (*model.Keyset, error) {
	return f.keyset, f.err
}
func (f fakeKeyManager) LookupNPKeys(context.Context, string, string) (string, string, error) {
	return "", "", nil
}
func (f fakeKeyManager) DeleteKeyset(context.Context, string) error { return nil }

type keysRegistry struct {
	keysOnlyRegistry
	keys map[string]string
	err  error
}

func (r keysRegistry) EncryptionKey(_ context.Context, id string) (string, error) {
	return r.keys[id], r.err
}

func onStatusBody(action string) []byte {
	return []byte(`{"context":{"action":"` + action + `","senderId":"a.local","receiverId":"b.local","transactionId":"t-1","messageId":"m-1"},` +
		`"message":{"action":{"action_id":"t-1","action_status":"accepted","update_count":1}}}`)
}

func TestOpenActionDecryptsAndMarksTheContext(t *testing.T) {
	t.Parallel()

	own := newEnvKeys(t)
	step, err := newOpenActionStep(fakeKeyManager{keyset: &model.Keyset{EncrPrivate: own.private}})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := exchangeenvelope.SealBody(onStatusBody("on_status"), own.public)
	if err != nil {
		t.Fatal(err)
	}
	ctx := &model.StepContext{Context: context.Background(), Body: sealed, OwnSubscriberID: "b.local"}
	if err := step.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if _, status, err := actionmsg.DecodeOnStatus(ctx.Body); err != nil || status.ActionStatus != "accepted" {
		t.Errorf("opened body = %s (%v)", ctx.Body, err)
	}
	if !exchangeenvelope.Opened(ctx) {
		t.Error("the context was not marked as opened")
	}
}

func TestOpenActionRefusesWhatDoesNotOpen(t *testing.T) {
	t.Parallel()

	own, other := newEnvKeys(t), newEnvKeys(t)
	step, _ := newOpenActionStep(fakeKeyManager{keyset: &model.Keyset{EncrPrivate: own.private}})
	toOther, _ := exchangeenvelope.SealBody(onStatusBody("cancel"), other.public)
	for name, body := range map[string][]byte{
		"plain text":         onStatusBody("confirm"),
		"for another key":    toOther,
		"not a JSON message": []byte("nope"),
	} {
		ctx := &model.StepContext{Context: context.Background(), Body: body, OwnSubscriberID: "b.local"}
		err := step.Run(ctx)
		var coded *model.CodedErr
		if name == "not a JSON message" {
			// Not an action message at all: nothing for this step to open.
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if !errors.As(err, &coded) || coded.Code != "ENCRYPTION_FAILED" || coded.HTTPStatus() != 400 {
			t.Errorf("%s: got %v, want a 400 ENCRYPTION_FAILED", name, err)
		}
		if exchangeenvelope.Opened(ctx) {
			t.Errorf("%s: marked as opened", name)
		}
	}
}

func TestOpenActionLeavesOtherMessagesAlone(t *testing.T) {
	t.Parallel()

	step, _ := newOpenActionStep(fakeKeyManager{})
	body := []byte(`{"context":{"action":"discover","senderId":"a.local"},"message":{"x":1}}`)
	ctx := &model.StepContext{Context: context.Background(), Body: body}
	if err := step.Run(ctx); err != nil || string(ctx.Body) != string(body) || exchangeenvelope.Opened(ctx) {
		t.Fatalf("a discover was touched: %s, %v", ctx.Body, err)
	}
}

func TestOpenActionWithoutAKeyFailsClosed(t *testing.T) {
	t.Parallel()

	step, _ := newOpenActionStep(fakeKeyManager{keyset: &model.Keyset{}})
	ctx := &model.StepContext{Context: context.Background(), Body: onStatusBody("confirm"), OwnSubscriberID: "b.local"}
	if err := step.Run(ctx); err == nil {
		t.Fatal("an action was passed with no key to open it")
	}
	if _, err := newOpenActionStep(nil); err == nil {
		t.Error("a step with no key manager was built")
	}
}

func answerBody() []byte {
	return []byte(`{"context":{"action":"on_confirm","senderId":"b.local","receiverId":"a.local","transactionId":"t-1","messageId":"m-1"},` +
		`"message":{"action":{"action_id":"t-1","action_status":"requested","update_count":0}}}`)
}

func TestSealActionEncryptsTheAnswerToTheSender(t *testing.T) {
	t.Parallel()

	sender := newEnvKeys(t)
	step, err := newSealActionStep(keysRegistry{keys: map[string]string{"a.local": sender.public}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := &model.StepContext{Context: context.Background(), ResponseBody: answerBody()}
	if err := step.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ctx.ResponseBody), "action_status") {
		t.Fatalf("the answer shows its action: %s", ctx.ResponseBody)
	}
	opened, err := exchangeenvelope.OpenBody(ctx.ResponseBody, sender.private)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Message struct {
			Action json.RawMessage `json:"action"`
		} `json:"message"`
	}
	if err := json.Unmarshal(opened, &in); err != nil || !strings.Contains(string(in.Message.Action), "requested") {
		t.Errorf("opened answer = %s (%v)", opened, err)
	}
}

func TestSealActionKeepsErrorsAndOtherAnswersInClear(t *testing.T) {
	t.Parallel()

	step, _ := newSealActionStep(keysRegistry{})
	for name, body := range map[string]string{
		"error":     `{"context":{"action":"on_confirm","senderId":"b","receiverId":"a"},"message":{"error":{"code":"X","message":"y"}}}`,
		"discover":  `{"context":{"action":"on_discover"},"message":{"catalogs":[]}}`,
		"no answer": ``,
	} {
		ctx := &model.StepContext{Context: context.Background(), ResponseBody: []byte(body)}
		if err := step.Run(ctx); err != nil || string(ctx.ResponseBody) != body {
			t.Errorf("%s: changed to %s (%v)", name, ctx.ResponseBody, err)
		}
	}
}

func TestSealActionWithoutAPublishedKeyIsNotSent(t *testing.T) {
	t.Parallel()

	step, _ := newSealActionStep(keysRegistry{keys: map[string]string{}})
	ctx := &model.StepContext{Context: context.Background(), ResponseBody: answerBody()}
	err := step.Run(ctx)
	var coded *model.CodedErr
	if !errors.As(err, &coded) || coded.Code != "EXCHANGE_NOT_ADMITTED" {
		t.Fatalf("got %v, want EXCHANGE_NOT_ADMITTED", err)
	}
	if !strings.Contains(string(ctx.ResponseBody), "action_status") {
		t.Error("the answer was altered")
	}

	failing, _ := newSealActionStep(keysRegistry{err: errors.New("down")})
	if err := failing.Run(&model.StepContext{Context: context.Background(), ResponseBody: answerBody()}); err == nil {
		t.Error("a registry that could not be asked let the answer through in clear")
	}
	if _, err := newSealActionStep(keysOnlyRegistry{}); err == nil {
		t.Error("a registry that cannot name keys was accepted")
	}
}
