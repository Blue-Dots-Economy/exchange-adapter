package actionentry

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
	"github.com/beckn-one/beckn-onix/pkg/log"
	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/definition"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/signer"
)

const (
	protocolVersion = "2.0.0"
	// How long a confirm's signature stays valid, as for the crawler's discover.
	signatureWindow  = 5 * time.Minute
	maxAnswerBytes   = 1 << 20
	codePrefixAuth   = "AUT_"
	signatureHeader  = "Signature"
	defaultConfirmTO = 10 * time.Second
)

// Signer signs a request as this exchange, and returns the Authorization
// header and the signature value in it (the answer is bound to that value).
type Signer interface {
	Sign(ctx context.Context, body []byte) (authorization, signature string, err error)
}

// Verifier checks an answer's Signature header against the key the peer's
// registry entry holds.
type Verifier interface {
	Verify(ctx context.Context, peer string, body []byte, signatureHeader, requestSignature string) error
}

// outcome is what became of one message sent to another exchange.
type outcome struct {
	kind   outcomeKind
	result actionmsg.Result // answered (confirm, cancel)
	reason string           // for the log, never a body
	// code is the code of a verified NACK the peer refused with (refused).
	code string
	// retry: a notAdmitted that may pass later (a key not yet published).
	retry bool
	// answer is a verified, decrypted answer body (answered, acked).
	answer []byte
}

type outcomeKind int

const (
	// noAnswer: timeout, 5xx, unreachable, unsigned or wrongly signed answer.
	noAnswer outcomeKind = iota
	// answered: a verified on_confirm, an action or a refusal.
	answered
	// notAdmitted: a verified NACK AUT_*, or a peer that publishes no encryption
	// key: the peer does not accept this exchange for it, or cannot be written to.
	notAdmitted
	// acked: a verified 200 to a message that has no answer content (on_status,
	// update).
	acked
	// refused: a verified NACK with any other code (for example
	// ENCRYPTION_FAILED): not a missing answer, so not worth retrying blindly.
	refused
)

// Keys are the encryption keys the sender needs (C120, C121).
type Keys interface {
	// EncryptionKey is the key a peer publishes, "" when it publishes none.
	EncryptionKey(ctx context.Context, peer string) (string, error)
	// Own is this exchange's own X25519 key pair (base64), to open answers and
	// to seal what the retry queue keeps.
	Own(ctx context.Context) (private, public string, err error)
}

// EncryptionKeys names the encryption key an exchange publishes. The registry
// plugin implements it.
type EncryptionKeys interface {
	EncryptionKey(ctx context.Context, participantID string) (string, error)
}

// keyring is Keys over the registry and the key manager.
type keyring struct {
	ownID    string
	registry EncryptionKeys
	keys     definition.KeyManager
}

func (k *keyring) EncryptionKey(ctx context.Context, peer string) (string, error) {
	return k.registry.EncryptionKey(ctx, peer)
}

func (k *keyring) Own(ctx context.Context) (string, string, error) {
	ks, err := k.keys.Keyset(ctx, k.ownID)
	if err != nil {
		return "", "", fmt.Errorf("reading the keyset: %w", err)
	}
	if ks == nil || ks.EncrPrivate == "" || ks.EncrPublic == "" {
		return "", "", fmt.Errorf("the key manager holds no encryption key for %s", k.ownID)
	}
	return ks.EncrPrivate, ks.EncrPublic, nil
}

// sender sends confirms to other exchanges (W7).
type sender struct {
	ownID   string
	signer  Signer
	verify  Verifier
	keys    Keys
	client  *http.Client
	timeout time.Duration
	now     func() time.Time
	newID   func() string
}

// confirm sends the request to the route's peer and reads what comes back. An
// answer counts only when its signature verifies against the peer's registry
// key (R22-4): a missing, wrong or foreign signature is no answer, so a
// forged "refused" cannot fail a user's action.
func (s *sender) confirm(ctx context.Context, rt Route, actionID string) outcome {
	messageID := s.newID()
	out := s.call(ctx, rt.Peer.ID, rt.Destination, actionmsg.ActionConfirm, actionID, messageID,
		func(c map[string]any) ([]byte, error) { return actionmsg.EncodeConfirm(c, rt.Request) })
	if out.kind != acked {
		return out
	}
	result, err := actionmsg.DecodeOnConfirm(out.answer, actionID, messageID)
	if err != nil {
		return outcome{reason: err.Error()}
	}
	return outcome{kind: answered, result: result}
}

// call sends one action message to a peer: it builds the message, encrypts its
// message.action to the key the peer publishes (C120; no key means nothing is
// sent), signs the whole body, posts it and verifies the signed answer. A 200
// answer is returned decrypted as outcome.answer with kind acked; the caller
// reads it when the message has an answer of its own.
func (s *sender) call(ctx context.Context, peer, destination, action, actionID, messageID string,
	encode func(context map[string]any) ([]byte, error)) outcome {
	plain, err := encode(actionmsg.MessageContext(action, protocolVersion, s.ownID, peer, actionID, messageID, s.now()))
	if err != nil {
		return outcome{reason: "the " + action + " could not be built"}
	}
	key, err := s.keys.EncryptionKey(ctx, peer)
	if err != nil {
		return outcome{reason: "the registry could not be asked for the peer's encryption key"}
	}
	body, err := exchangeenvelope.SealBody(plain, key)
	if errors.Is(err, exchangeenvelope.ErrNoKey) {
		return outcome{kind: notAdmitted, retry: true, reason: "the peer publishes no encryption key"}
	}
	if err != nil {
		return outcome{reason: "the " + action + " could not be encrypted"}
	}

	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, destination, bytes.NewReader(body))
	if err != nil {
		return outcome{reason: "the " + action + " could not be addressed"}
	}
	req.Header.Set("Content-Type", "application/json")
	authorization, requestSignature, err := s.signer.Sign(ctx, body)
	if err != nil {
		log.Errorf(ctx, err, "actionEntry: signing the %s", action)
		return outcome{reason: "the " + action + " could not be signed"}
	}
	req.Header.Set(model.AuthHeaderSubscriber, authorization)

	res, err := s.client.Do(req)
	if err != nil {
		return outcome{reason: "the peer could not be reached or did not answer in time"}
	}
	defer res.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(res.Body, maxAnswerBytes+1))
	if err != nil || len(answer) > maxAnswerBytes {
		return outcome{reason: "the peer's answer could not be read"}
	}
	if res.StatusCode >= 500 {
		return outcome{reason: fmt.Sprintf("the peer answered %d", res.StatusCode)}
	}

	sig := res.Header.Get(signatureHeader)
	if sig == "" {
		return outcome{reason: "the peer's answer is not signed"}
	}
	if err := s.verify.Verify(ctx, peer, answer, sig, requestSignature); err != nil {
		return outcome{reason: "the peer's answer is not signed by the peer: " + err.Error()}
	}

	if res.StatusCode != http.StatusOK {
		code := nackCode(answer)
		switch {
		case strings.HasPrefix(code, codePrefixAuth):
			return outcome{kind: notAdmitted, reason: "the peer refused with " + code}
		case code != "":
			return outcome{kind: refused, code: code, reason: "the peer refused with " + code}
		}
		return outcome{reason: fmt.Sprintf("the peer answered %d", res.StatusCode)}
	}
	own, _, err := s.keys.Own(ctx)
	if err != nil {
		return outcome{reason: "this exchange's encryption key could not be read"}
	}
	opened, err := exchangeenvelope.OpenBody(answer, own)
	if err != nil {
		return outcome{reason: "the peer's answer did not decrypt"}
	}
	return outcome{kind: acked, answer: opened}
}

// nackCode is the code of a NACK's message.error, or "".
func nackCode(body []byte) string {
	var nack struct {
		Message struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		} `json:"message"`
	}
	_ = json.Unmarshal(body, &nack)
	return nack.Message.Error.Code
}

// keySigner signs as this exchange with the key manager, as the crawler signs
// its discover: the same signer, the same header.
type keySigner struct {
	ownID  string
	keys   definition.KeyManager
	signer *signer.Signer
	now    func() time.Time
}

func (k *keySigner) Sign(ctx context.Context, body []byte) (string, string, error) {
	ks, err := k.keys.Keyset(ctx, k.ownID)
	if err != nil {
		return "", "", fmt.Errorf("reading the signing keyset: %w", err)
	}
	if ks == nil || ks.SigningPrivate == "" || ks.UniqueKeyID == "" {
		return "", "", fmt.Errorf("the key manager holds no signing key for %s", k.ownID)
	}
	created := k.now().Unix()
	expires := k.now().Add(signatureWindow).Unix()
	signature, err := k.signer.Sign(ctx, body, ks.SigningPrivate, created, expires)
	if err != nil {
		return "", "", err
	}
	return fmt.Sprintf(
		`Signature keyId="%s|%s|ed25519",algorithm="ed25519",created="%d",expires="%d",`+
			`headers="(created) (expires) digest",signature="%s"`,
		k.ownID, ks.UniqueKeyID, created, expires, signature), signature, nil
}

// ackVerifier verifies an answer as validateAckSign does, with one more rule:
// the key must be the peer's own.
type ackVerifier struct {
	keys      definition.KeyManager
	validator definition.SignValidator
}

func (a *ackVerifier) Verify(ctx context.Context, peer string, body []byte, header, requestSignature string) error {
	subscriber, keyID, err := keyIDOf(header)
	if err != nil {
		return err
	}
	if subscriber != peer {
		return fmt.Errorf("signed by %q, not %q", subscriber, peer)
	}
	publicKey, _, err := a.keys.LookupNPKeys(ctx, subscriber, keyID)
	if err != nil {
		return fmt.Errorf("no key for %s|%s: %w", subscriber, keyID, err)
	}
	if raw, err := decodeKey(publicKey); err != nil || len(raw) != ed25519.PublicKeySize {
		return errors.New("the peer's registry key is not an Ed25519 key")
	}
	return a.validator.ValidateAck(&model.StepContext{Context: ctx}, body, header, requestSignature, publicKey, false)
}

// keyIDOf reads <subscriber>|<unique key id>|ed25519 from keyId="...".
func keyIDOf(header string) (subscriber, keyID string, err error) {
	const marker = `keyId="`
	i := strings.Index(header, marker)
	if i < 0 {
		return "", "", errors.New("the Signature header has no keyId")
	}
	rest := header[i+len(marker):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return "", "", errors.New("the Signature header's keyId is not closed")
	}
	parts := strings.Split(rest[:end], "|")
	if len(parts) != 3 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", "", errors.New("the Signature header's keyId is not subscriber|key|algorithm")
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), nil
}

func decodeKey(key string) ([]byte, error) { return base64.StdEncoding.DecodeString(key) }
