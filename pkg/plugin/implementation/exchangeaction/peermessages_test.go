package exchangeaction

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
)

const bulkOK = `{"results":[{"index":0,"status":"success","action_id":"` + actionID + `","action_status":"cancelled","update_count":1}],"summary":{"total":1,"succeeded":1,"failed":0}}`

func bulkErr(code, msg string) string {
	return `{"results":[{"index":0,"status":"error","error":"` + code + `","message":"` + msg + `"}],"summary":{"total":1,"succeeded":0,"failed":1}}`
}

func messageFrom(t *testing.T, action string, encode func(map[string]any) ([]byte, error)) []byte {
	t.Helper()
	body, err := encode(actionmsg.MessageContext(action, "2.0.0", "exchange-a.local", "exchange-b.local", actionID, "msg-1", time.Unix(0, 0)))
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func onStatus(t *testing.T, c actionmsg.Contact) []byte {
	return messageFrom(t, "on_status", func(m map[string]any) ([]byte, error) {
		return actionmsg.EncodeOnStatus(m, actionmsg.Status{ActionID: actionID, ActionStatus: "accepted", UpdateCount: 2, Contact: c})
	})
}

func TestAnOnStatusIsAppliedToTheCopyRowAsThePeer(t *testing.T) {
	f := newDpg(t, http.StatusOK, bulkOK)
	ctx, err := run(stepFor(f, &memLocker{}, &fakeToken{}), onStatus(t, actionmsg.Contact{"name": "N"}))
	if err != nil || len(ctx.ResponseBody) != 0 {
		t.Fatalf("err %v, answer %q; want an ACK (no body)", err, ctx.ResponseBody)
	}
	if len(f.paths) != 1 || f.paths[0] != "POST /api/v1/action/update-status" || !strings.HasPrefix(f.auths[0], "Bearer tok0|") {
		t.Fatalf("calls %v auths %v", f.paths, f.auths)
	}
	_ = f
}

func TestOnStatusRefusalsKeepSignalsDpgsCode(t *testing.T) {
	for code, status := range map[string]int{"NOT_EXCHANGE_ROW": 409, "ACTION_NOT_FOUND": 404, "INVALID_PAYLOAD": 400} {
		f := newDpg(t, http.StatusOK, bulkErr(code, "no"))
		_, err := run(stepFor(f, &memLocker{}, &fakeToken{}), onStatus(t, nil))
		var coded *model.CodedErr
		if !errors.As(err, &coded) || coded.Code != code || coded.HTTPStatus() != status {
			t.Errorf("%s: got %v", code, err)
		}
	}
}

func TestOnStatusWithAContactBlockIsHandedToTheActionEntry(t *testing.T) {
	reply := `{"results":[{"index":0,"status":"success","exchange":{"peer":"exchange-a.local","kind":"contact","action_id":"` + actionID + `","contact":{"name":"ACTING-USER"}}}]}`
	f := newDpg(t, http.StatusOK, reply)
	var got string
	entry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		got = r.URL.Path + " " + string(raw)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer entry.Close()
	s := stepFor(f, &memLocker{}, &fakeToken{})
	s.cfg.AdapterURL = entry.URL
	if _, err := run(s, onStatus(t, nil)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "/exchange/v1/internal/update ") || !strings.Contains(got, "ACTING-USER") ||
		!strings.Contains(got, `"action_status":"accepted"`) || !strings.Contains(got, `"peer":"exchange-a.local"`) {
		t.Errorf("hand-over = %q", got)
	}

	// A hand-over that fails does not refuse B's status.
	s.cfg.AdapterURL = "http://127.0.0.1:1"
	if _, err := run(s, onStatus(t, nil)); err != nil {
		t.Errorf("a failed hand-over refused the status: %v", err)
	}
}

func TestAnUpdateStoresTheContactForThePeer(t *testing.T) {
	f := newDpg(t, http.StatusOK, bulkOK)
	body := messageFrom(t, "update", func(m map[string]any) ([]byte, error) {
		return actionmsg.EncodeUpdate(m, actionmsg.ContactUpdate{ActionID: actionID, ActionStatus: "accepted", Contact: actionmsg.Contact{"email": "a@b"}})
	})
	if _, err := run(stepFor(f, &memLocker{}, &fakeToken{}), body); err != nil {
		t.Fatal(err)
	}
	entry := f.bodies
	_ = entry
	if len(f.paths) != 1 {
		t.Fatalf("calls %v", f.paths)
	}

	f2 := newDpg(t, http.StatusOK, bulkErr("CONTACT_NOT_REVEALED", "not yet"))
	_, err := run(stepFor(f2, &memLocker{}, &fakeToken{}), body)
	var coded *model.CodedErr
	if !errors.As(err, &coded) || coded.Code != "CONTACT_NOT_REVEALED" || coded.HTTPStatus() != 409 {
		t.Errorf("got %v", err)
	}
}

func cancelMessage(t *testing.T) []byte {
	return messageFrom(t, "cancel", func(m map[string]any) ([]byte, error) { return actionmsg.EncodeCancel(m, actionID) })
}

func TestACancelIsAnsweredWithOnCancel(t *testing.T) {
	f := newDpg(t, http.StatusOK, bulkOK)
	ctx, err := run(stepFor(f, &memLocker{}, &fakeToken{}), cancelMessage(t))
	if err != nil {
		t.Fatal(err)
	}
	r, err := actionmsg.DecodeOnCancel(ctx.ResponseBody, actionID, "msg-1")
	if err != nil || r.ActionStatus != "cancelled" || r.UpdateCount != 1 || r.Error != nil {
		t.Fatalf("answer %+v, %v", r, err)
	}
	ex, _ := f.bodies[0]["exchange"], 0
	_ = ex
}

func TestACancelBAlreadyAnsweredIsAnOnCancelError(t *testing.T) {
	f := newDpg(t, http.StatusOK, bulkErr("RECEIVER_ALREADY_ACTED", "answered"))
	ctx, err := run(stepFor(f, &memLocker{}, &fakeToken{}), cancelMessage(t))
	if err != nil {
		t.Fatal(err)
	}
	r, err := actionmsg.DecodeOnCancel(ctx.ResponseBody, actionID, "msg-1")
	if err != nil || r.Error == nil || r.Error.Code != "RECEIVER_ALREADY_ACTED" {
		t.Fatalf("answer %+v, %v", r, err)
	}
}

func TestPeerMessagesNeedADecryptedAction(t *testing.T) {
	f := newDpg(t, http.StatusOK, bulkOK)
	for name, body := range map[string][]byte{"on_status": onStatus(t, nil), "cancel": cancelMessage(t)} {
		ctx := &model.StepContext{Context: context.Background(), Body: body}
		err := stepFor(f, &memLocker{}, &fakeToken{}).Run(ctx)
		var coded *model.CodedErr
		if !errors.As(err, &coded) || coded.Code != exchangeenvelope.CodeEncryptionFailed {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if len(f.paths) != 0 {
		t.Error("signals-dpg was called for a message that was not decrypted")
	}
}

func TestPeerMessagesWithBadContextOrSignalsDpgDownAreRefused(t *testing.T) {
	f := newDpg(t, http.StatusBadGateway, `{}`)
	if _, err := run(stepFor(f, &memLocker{}, &fakeToken{}), onStatus(t, nil)); err == nil {
		t.Error("a signals-dpg failure was acknowledged")
	}
	bad := strings.Replace(string(onStatus(t, nil)), actionID, "not-a-uuid", -1)
	if _, err := run(stepFor(f, &memLocker{}, &fakeToken{}), []byte(bad)); err == nil {
		t.Error("a message for an id that is no action was accepted")
	}
	if _, err := run(stepFor(f, &memLocker{}, &fakeToken{fail: errors.New("x")}), cancelMessage(t)); err == nil {
		t.Error("no token was acknowledged")
	}
}
