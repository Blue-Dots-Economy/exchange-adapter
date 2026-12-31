package actionentry

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/signer"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/signvalidator"
)

const (
	ownID    = "exchange-a.local"
	peerID   = "exchange-b.local"
	actionID = "33333333-3333-3333-3333-333333333333"

	// B's pack, and the pack A stores its records under (the agreement maps one to the other).
	packB = "https://exchange-b.local/schemas/blue_dot/jobs/job_posting_1.0/attributes.yaml"
	packA = "https://exchange-a.local/schemas/blue_dot/jobs/job_posting_2.0/attributes.yaml"
)

// keypair is an Ed25519 key as the key manager holds it: base64 seed and public key.
type keypair struct{ seed, public string }

func newKeypair(t *testing.T, fill byte) keypair {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = fill
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return keypair{seed: base64.StdEncoding.EncodeToString(seed), public: base64.StdEncoding.EncodeToString(pub)}
}

// encKey is an X25519 key pair as the key manager holds it (base64).
type encKey struct{ private, public string }

func newEncKey(t *testing.T) encKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return encKey{
		private: base64.StdEncoding.EncodeToString(k.Bytes()),
		public:  base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()),
	}
}

// fakeRing is A's encryption keys: its own, and the key the registry gives for a peer.
type fakeRing struct {
	own   encKey
	peers map[string]string
	err   error
}

func (f *fakeRing) EncryptionKey(_ context.Context, peer string) (string, error) {
	return f.peers[peer], f.err
}
func (f *fakeRing) Own(context.Context) (string, string, error) {
	return f.own.private, f.own.public, nil
}

// fakeKeys is a key manager: A's own keyset, and the public keys of others.
type fakeKeys struct {
	own    keypair
	others map[string]keypair // "subscriber|kid" -> key
}

func (k *fakeKeys) GenerateKeyset() (*model.Keyset, error) { return nil, errors.New("n/a") }
func (k *fakeKeys) InsertKeyset(context.Context, string, *model.Keyset) error {
	return errors.New("n/a")
}
func (k *fakeKeys) DeleteKeyset(context.Context, string) error { return errors.New("n/a") }
func (k *fakeKeys) Keyset(_ context.Context, id string) (*model.Keyset, error) {
	return &model.Keyset{SubscriberID: id, UniqueKeyID: "key-a", SigningPrivate: k.own.seed, SigningPublic: k.own.public}, nil
}
func (k *fakeKeys) LookupNPKeys(_ context.Context, sub, kid string) (string, string, error) {
	if kp, ok := k.others[sub+"|"+kid]; ok {
		return kp.public, "", nil
	}
	return "", "", errors.New("no such key")
}

// fakeRegistry lists the admitted networks.
type fakeRegistry struct {
	networks []model.AdmittedNetwork
	err      error
}

func (f fakeRegistry) AdmittedNetworks(context.Context) ([]model.AdmittedNetwork, error) {
	return f.networks, f.err
}

// peerNetwork is exchange B as A admitted it: a source of packB, stored as packA,
// and (for the on_status tests, where this Adapter plays B) a requester of ours.
func peerNetwork(discoveryURL string) model.AdmittedNetwork {
	return model.AdmittedNetwork{
		ID: peerID, DiscoveryURL: discoveryURL,
		Agreement: model.Agreement{Source: &model.FederationDirection{
			SchemaPacks:    []string{packB},
			SchemaMappings: []model.SchemaMapping{{SchemaPack: packB, MapTo: packA}},
		}, Requester: &model.FederationDirection{SchemaPacks: []string{packA}}},
	}
}

// fakeDpg is signals-dpg A: the perform route, and update-status.
type fakeDpg struct {
	mu            sync.Mutex
	srv           *httptest.Server
	performStatus int
	performBody   string
	performHeader http.Header

	performReqs  []*http.Request
	performBody_ [][]byte
	updateAuths  []string
	updates      [][]map[string]any
	updateStatus int
	updateReply  string
}

func newDpg(t *testing.T) *fakeDpg {
	t.Helper()
	f := &fakeDpg{performStatus: http.StatusCreated, updateStatus: http.StatusOK, updateReply: `{"results":[{"index":0,"status":"success"}],"summary":{"total":1,"succeeded":1,"failed":0}}`}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		defer f.mu.Unlock()
		// The Adapter's own update-status calls carry a bearer token; the user's
		// (passed through) carry the service token header instead.
		if r.URL.Path == "/api/v1/action/update-status" && r.Header.Get(ServiceTokenHeader) == "" {
			f.updateAuths = append(f.updateAuths, r.Header.Get("Authorization")+"|"+r.Header.Get("x-api-key"))
			var u []map[string]any
			_ = json.Unmarshal(raw, &u)
			f.updates = append(f.updates, u)
			w.WriteHeader(f.updateStatus)
			_, _ = w.Write([]byte(f.updateReply))
			return
		}
		f.performReqs = append(f.performReqs, r)
		f.performBody_ = append(f.performBody_, raw)
		for k, vs := range f.performHeader {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(f.performStatus)
		_, _ = w.Write([]byte(f.performBody))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

const privateRequest = `{
  "action_type": "apply",
  "source_item": {"item_network": "blue_dot", "item_domain": "jobs", "item_type": "profile_1.0", "item_id": "11111111-1111-1111-1111-111111111111", "item_instance_url": "https://api.a.example"},
  "target_item": {"item_network": "exchange-b.local", "item_domain": "jobs", "item_type": "job_posting_2.0", "item_id": "22222222-2222-2222-2222-222222222222", "item_instance_url": "https://api.b.example"},
  "source_item_owner": "ref-1",
  "requirements_snapshot": {"cv": {"name": "PRIVATE-FIELD"}},
  "exchange_gate": {"channel": "self", "age": "adult", "guardian": "not_required"}
}`

// copyEntry is a success entry of signals-dpg A for a copy target (C100).
func copyEntry(index int, id string) string {
	return fmt.Sprintf(`{"index":%d,"status":"success","action_id":%q,"action_type":"apply","action_status":"requested","update_count":0,`+
		`"source_item_id":"11111111-1111-1111-1111-111111111111","target_item_id":"22222222-2222-2222-2222-222222222222",`+
		`"exchange":{"peer":%q,"request":%s}}`, index, id, peerID, privateRequest)
}

func localEntry(index int) string {
	return fmt.Sprintf(`{"index":%d,"status":"success","action_id":"l-%d","action_type":"apply","action_status":"created","update_count":0}`, index, index)
}

func errorEntryJSON(index int) string {
	return fmt.Sprintf(`{"index":%d,"status":"error","error":"ACTION_LIMIT_REACHED","message":"one is open"}`, index)
}

func envelopeOf(entries ...string) string {
	ok := 0
	for _, e := range entries {
		if strings.Contains(e, `"status":"success"`) {
			ok++
		}
	}
	return fmt.Sprintf(`{"results":[%s],"summary":{"total":%d,"succeeded":%d,"failed":%d}}`,
		strings.Join(entries, ","), len(entries), ok, len(entries)-ok)
}

// peerMode is how the fake exchange B behaves.
type peerMode struct {
	result       *actionmsg.Result // on_confirm / on_cancel content; default: created, update_count 0
	status       int               // HTTP status; default 200
	nackCode     string            // answer a NACK with this code instead
	unsigned     bool
	signWith     *keypair // sign with another key than B's
	keyIDSubject string   // name another subscriber in keyId
	transaction  string   // answer for another transaction
	sleep        time.Duration
	plainAnswer  bool // answer without encrypting message.action
}

// fakePeer is exchange B's front door: /confirm, /cancel and the like. It opens
// what it receives with its own key and seals its answers to A's.
type fakePeer struct {
	mu       sync.Mutex
	srv      *httptest.Server
	mode     peerMode
	received [][]byte // opened: what the Adapter meant
	wire     [][]byte // as it crossed the wire
	auths    []string
	paths    []string
	key      keypair
	enc      encKey // B's own encryption key
	aPublic  string // A's published encryption key
}

func newPeer(t *testing.T, key keypair, enc encKey, aPublic string) *fakePeer {
	t.Helper()
	p := &fakePeer{key: key, enc: enc, aPublic: aPublic}
	sgn, _, _ := signer.New(context.Background(), &signer.Config{})
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.wire = append(p.wire, raw)
		p.auths = append(p.auths, r.Header.Get("Authorization"))
		p.paths = append(p.paths, r.Method+" "+r.URL.Path)
		mode := p.mode
		p.mu.Unlock()
		if mode.sleep > 0 {
			time.Sleep(mode.sleep)
		}

		opened, err := exchangeenvelope.OpenBody(raw, p.enc.private)
		if err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		p.received = append(p.received, opened)
		p.mu.Unlock()
		var head struct {
			Context map[string]any `json:"context"`
		}
		_ = json.Unmarshal(opened, &head)
		becknContext := head.Context
		received, _ := becknContext["action"].(string)

		answerAction := actionmsg.ActionOnConfirm
		if received == actionmsg.ActionCancel {
			answerAction = actionmsg.ActionOnCancel
		}
		answerCtx := actionmsg.AnswerContext(becknContext, answerAction, time.Now())
		if mode.transaction != "" {
			answerCtx["transactionId"] = mode.transaction
		}
		var body []byte
		status := http.StatusOK
		switch {
		case mode.nackCode != "":
			status = http.StatusBadRequest
			body = []byte(`{"message":{"status":"NACK","error":{"code":"` + mode.nackCode + `","message":"no"}}}`)
		case received == actionmsg.ActionOnStatus || received == actionmsg.ActionUpdate:
			body = []byte(`{"message":{"status":"ACK","messageId":"x"}}`)
		default:
			transaction, _ := becknContext["transactionId"].(string)
			result := actionmsg.Result{ActionID: transaction, ActionStatus: "created"}
			if mode.result != nil {
				result = *mode.result
				if result.Error == nil && result.ActionID == "" {
					result.ActionID = transaction
				}
			}
			body, _ = actionmsg.EncodeOnConfirm(answerCtx, result)
			if !mode.plainAnswer {
				body, err = exchangeenvelope.SealBody(body, p.aPublic)
				if err != nil {
					http.Error(w, "seal", http.StatusInternalServerError)
					return
				}
			}
		}
		if mode.status != 0 {
			status = mode.status
		}
		if !mode.unsigned {
			key, subject := p.key, peerID
			if mode.signWith != nil {
				key = *mode.signWith
			}
			if mode.keyIDSubject != "" {
				subject = mode.keyIDSubject
			}
			created, expires := time.Now().Unix(), time.Now().Add(5*time.Minute).Unix()
			sig, _ := sgn.SignAck(context.Background(), body, requestSignature(r.Header.Get("Authorization")), key.seed, created, expires)
			w.Header().Set("Signature", fmt.Sprintf(
				`Signature keyId="%s|key-b|ed25519",algorithm="ed25519",created="%d",expires="%d",headers="(created) (expires) digest request-signature",signature="%s"`,
				subject, created, expires, sig))
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func requestSignature(authorization string) string {
	const marker = `,signature="`
	i := strings.Index(authorization, marker)
	if i < 0 {
		return ""
	}
	rest := authorization[i+len(marker):]
	return rest[:strings.IndexByte(rest, '"')]
}

// fakeToken counts how it is used.
type fakeToken struct {
	mu      sync.Mutex
	dropped int
	fail    error
}

func (f *fakeToken) Bearer(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return "", f.fail
	}
	return fmt.Sprintf("Bearer adapter-token-%d", f.dropped), nil
}
func (f *fakeToken) Forget() { f.mu.Lock(); f.dropped++; f.mu.Unlock() }

// rig is A's Adapter with signals-dpg A and exchange B behind it.
type rig struct {
	dpg   *fakeDpg
	peer  *fakePeer
	token *fakeToken
	h     *Handler
	keyA  keypair
	keyB  keypair
	encA  encKey
	encB  encKey
	ring  *fakeRing
	reg   *fakeRegistry
	queue *Queue
	store *memStore
}

func newRig(t *testing.T, confirmTimeout time.Duration) *rig {
	t.Helper()
	r := &rig{dpg: newDpg(t), token: &fakeToken{}, keyA: newKeypair(t, 1), keyB: newKeypair(t, 2), encA: newEncKey(t), encB: newEncKey(t)}
	r.ring = &fakeRing{own: r.encA, peers: map[string]string{peerID: r.encB.public}}
	r.peer = newPeer(t, r.keyB, r.encB, r.encA.public)
	r.store = newMemStore()
	r.queue = NewQueue(r.store, r.ring, ownID, time.Now)
	r.reg = &fakeRegistry{networks: []model.AdmittedNetwork{peerNetwork(r.peer.srv.URL + "/discover")}}
	keys := &fakeKeys{own: r.keyA, others: map[string]keypair{peerID + "|key-b": r.keyB}}
	validator, _, err := signvalidator.New(context.Background(), &signvalidator.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sgn, _, _ := signer.New(context.Background(), &signer.Config{})
	r.h = New(Deps{
		OwnID: ownID, SignalsDpgURL: r.dpg.srv.URL, Token: r.token, Registry: r.reg,
		Signer:         &keySigner{ownID: ownID, keys: keys, signer: sgn, now: time.Now},
		Verifier:       &ackVerifier{keys: keys, validator: validator},
		ConfirmTimeout: confirmTimeout,
		Keys:           r.ring,
		Queue:          r.queue,
		NewID:          func() string { return "msg-fixed" },
	})
	return r
}

// perform sends a perform call as a browser would and returns the answer.
func (r *rig) perform(t *testing.T, path string, body string, headers map[string]string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.RemoteAddr = "203.0.113.9:5555"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	return rec.Result()
}

func readBody(t *testing.T, res *http.Response) string {
	t.Helper()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// decodeEnvelope reads the answer's envelope.
func decodeEnvelope(t *testing.T, body string) (results []map[string]any, summary map[string]any) {
	t.Helper()
	var env struct {
		Results []map[string]any `json:"results"`
		Summary map[string]any   `json:"summary"`
	}
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("answer is not an envelope: %v\n%s", err, body)
	}
	return env.Results, env.Summary
}

func httptestRequest(method, path string) *http.Request {
	return httptest.NewRequest(method, path, nil)
}
func newRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }

// memStore is the retry queue's storage in memory.
type memStore struct {
	mu      sync.Mutex
	records map[string][]byte
	due     map[string]time.Time
}

func newMemStore() *memStore {
	return &memStore{records: map[string][]byte{}, due: map[string]time.Time{}}
}

func (m *memStore) Put(_ context.Context, id string, due time.Time, record []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.records[id]; ok {
		return false, nil
	}
	m.records[id], m.due[id] = record, due
	return true, nil
}

func (m *memStore) Claim(_ context.Context, now time.Time, lease time.Duration) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, due := range m.due {
		if !due.After(now) {
			m.due[id] = now.Add(lease)
			return m.records[id], true, nil
		}
	}
	return nil, false, nil
}

func (m *memStore) Reschedule(_ context.Context, id string, due time.Time, record []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records[id], m.due[id] = record, due
	return nil
}

func (m *memStore) Done(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.records, id)
	delete(m.due, id)
	return nil
}

// makeDue brings every queued job's due time to now, as time passing would.
func (m *memStore) makeDue() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id := range m.due {
		m.due[id] = time.Unix(0, 0)
	}
}

func (m *memStore) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.records)
}
