package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
	"github.com/beckn-one/beckn-onix/pkg/log"
	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/definition"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
)

// encryptionKeys is the half of the registry sealAction needs: the encryption
// key an exchange publishes (C121). Narrowed, like crossNetworkRequester, so a
// plugin that cannot name it fails at startup, not per request.
type encryptionKeys interface {
	EncryptionKey(ctx context.Context, participantID string) (string, error)
}

// codeNotAdmitted is the code for an answer that cannot be sent to an exchange
// that publishes no encryption key (R25-13).
const codeNotAdmitted = "EXCHANGE_NOT_ADMITTED"

// openActionStep decrypts message.action of an incoming action message
// (confirm, on_status, update, cancel) with this exchange's own X25519 key
// (C120). List it after validateSign, so the signature, which covers the
// ciphertext, is checked first, and before every step that reads the action.
// A message.action that is not an envelope, or does not open, is a NACK
// ENCRYPTION_FAILED: there is no plain-text fallback.
//
// The plaintext stays in the step context's body in memory; it is never logged.
type openActionStep struct {
	keys definition.KeyManager
}

func newOpenActionStep(km definition.KeyManager) (definition.Step, error) {
	if km == nil {
		return nil, errors.New("invalid config: KeyManager plugin not configured")
	}
	return &openActionStep{keys: km}, nil
}

func (s *openActionStep) Run(ctx *model.StepContext) error {
	action := extractBecknAction(ctx.Body)
	if !actionmsg.IsAction(action) {
		return nil
	}
	if ctx.OwnSubscriberID == "" {
		return model.NewCodedErr(http.StatusInternalServerError, exchangeenvelope.CodeEncryptionFailed,
			errors.New("this module has no subscriberId to decrypt with"))
	}
	ks, err := s.keys.Keyset(ctx, ctx.OwnSubscriberID)
	if err != nil || ks == nil || ks.EncrPrivate == "" {
		log.Errorf(ctx, err, "openAction: no encryption key for %s in the key manager", ctx.OwnSubscriberID)
		return model.NewCodedErr(http.StatusInternalServerError, exchangeenvelope.CodeEncryptionFailed,
			errors.New("this exchange could not read the message"))
	}
	opened, err := exchangeenvelope.OpenBody(ctx.Body, ks.EncrPrivate)
	if err != nil {
		log.Infof(ctx, "openAction: a %s from %s did not decrypt", action, senderOf(ctx.Body))
		return model.NewBadReqErr(exchangeenvelope.CodeEncryptionFailed, exchangeenvelope.ErrEncryption)
	}
	ctx.Body = opened
	ctx.WithContext(exchangeenvelope.MarkOpened(ctx.Context))
	return nil
}

// sealActionStep encrypts message.action of the answer a step set (on_confirm,
// on_cancel) to the exchange that sent the request, with the key that exchange
// publishes (C121). List it after the step that answers and before signAck,
// which signs what is sent. An answer with no action (message.error: codes and
// messages only) stays in clear.
type sealActionStep struct {
	keys encryptionKeys
}

func newSealActionStep(registry definition.RegistryLookup) (definition.Step, error) {
	keys, ok := registry.(encryptionKeys)
	if !ok {
		return nil, fmt.Errorf("invalid config: the Registry plugin cannot name an exchange's encryption key, " +
			"so sealAction would send answers in clear")
	}
	return &sealActionStep{keys: keys}, nil
}

func (s *sealActionStep) Run(ctx *model.StepContext) error {
	if len(ctx.ResponseBody) == 0 {
		return nil
	}
	if !actionmsg.IsAction(extractBecknAction(ctx.ResponseBody)) {
		return nil
	}
	_, becknContext, becknErr := model.ExtractContext(ctx.ResponseBody)
	if becknErr != nil {
		return fmt.Errorf("sealAction: the answer has no context: %w", becknErr)
	}
	receiver, _ := becknContext["receiverId"].(string)
	key, err := s.keys.EncryptionKey(ctx, receiver)
	if err != nil {
		log.Errorf(ctx, err, "sealAction: the registry could not be asked for %s's encryption key", receiver)
		return model.NewCodedErr(http.StatusBadGateway, "NET_DOWNSTREAM_UNAVAILABLE",
			errors.New("this exchange could not encrypt the answer"))
	}
	sealed, err := exchangeenvelope.SealBody(ctx.ResponseBody, key)
	switch {
	case errors.Is(err, exchangeenvelope.ErrNoKey):
		log.Warnf(ctx, "sealAction: %s publishes no encryption key; the answer is not sent", receiver)
		return model.NewCodedErr(http.StatusBadGateway, codeNotAdmitted,
			errors.New("this exchange cannot encrypt an answer to the sender"))
	case err != nil:
		return fmt.Errorf("sealAction: %w", err)
	}
	ctx.ResponseBody = sealed
	return nil
}

func senderOf(body []byte) string {
	_, becknContext, err := model.ExtractContext(body)
	if err != nil {
		return ""
	}
	return model.ResolveCallerID(becknContext, model.RoleBPP)
}
