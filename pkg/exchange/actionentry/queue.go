package actionentry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
	"github.com/redis/go-redis/v9"
)

// The retry queue (R25-7, W14): a message to another exchange that got no
// answer is kept in the Adapter's Redis and sent again, with a growing wait,
// for up to a day. The same action id and update count go out each time, so
// the other exchange applies it once.
//
// What a job holds is personal data (a contact, a prepared request), so the
// payload is encrypted to this exchange's own key (the envelope of C120, bound
// to the job's id): Redis holds nothing readable. Only the kind, the peer and
// the action id stay in clear, for the log.

// Job kinds.
const (
	jobConfirm  = "confirm"   // A: resend a confirm for a copy still requested
	jobOnStatus = "on_status" // B: A did not acknowledge B's answer
	jobUpdate   = "update"    // A: B did not acknowledge A's contact
)

const (
	retryKey       = "exchange:actions:retry"
	retryJobsKey   = "exchange:actions:retry:jobs"
	retryFirstWait = 30 * time.Second
	retryMaxWait   = time.Hour
	// RetryGiveUp is how long a message is retried.
	RetryGiveUp = 24 * time.Hour
	retryLease  = 2 * time.Minute
)

// job is one queued message.
type job struct {
	ID       string          `json:"id"`
	Kind     string          `json:"kind"`
	Peer     string          `json:"peer"`
	ActionID string          `json:"action_id"`
	Attempts int             `json:"attempts"`
	FirstAt  int64           `json:"first_at"`
	Payload  json.RawMessage `json:"payload"` // exchangeenvelope.Envelope
}

// Store is the queue's storage.
type Store interface {
	// Put adds a job due at `due`; false when a job with that id exists.
	Put(ctx context.Context, id string, due time.Time, record []byte) (bool, error)
	// Claim returns a job due at `now` and holds it for `lease`, so another
	// worker does not take it and a crashed one does not lose it.
	Claim(ctx context.Context, now time.Time, lease time.Duration) (record []byte, ok bool, err error)
	// Reschedule replaces a job's record and due time.
	Reschedule(ctx context.Context, id string, due time.Time, record []byte) error
	// Done removes a job.
	Done(ctx context.Context, id string) error
}

// Queue keeps the messages to retry.
type Queue struct {
	store Store
	keys  Keys
	ownID string
	now   func() time.Time
}

// NewQueue builds a queue on a store. keys seal what is kept.
func NewQueue(store Store, keys Keys, ownID string, now func() time.Time) *Queue {
	if now == nil {
		now = time.Now
	}
	return &Queue{store: store, keys: keys, ownID: ownID, now: now}
}

func (q *Queue) binding(j job) exchangeenvelope.Binding {
	return exchangeenvelope.Binding{
		SenderID: q.ownID, ReceiverID: q.ownID, TransactionID: j.ID, MessageID: "retry", Action: j.Kind,
	}
}

// Enqueue keeps a message for retry. discriminator separates messages of one
// action that must each be sent (an on_status per update count); the same
// message queued twice is kept once.
func (q *Queue) Enqueue(ctx context.Context, kind, peer, actionID, discriminator string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	j := job{
		ID: fmt.Sprintf("%s:%s:%s:%s", kind, peer, actionID, discriminator), Kind: kind, Peer: peer,
		ActionID: actionID, FirstAt: q.now().Unix(),
	}
	_, public, err := q.keys.Own(ctx)
	if err != nil {
		return fmt.Errorf("sealing the retry: %w", err)
	}
	env, err := exchangeenvelope.Seal(public, q.binding(j), raw)
	if err != nil {
		return fmt.Errorf("sealing the retry: %w", err)
	}
	if j.Payload, err = json.Marshal(env); err != nil {
		return err
	}
	record, err := json.Marshal(j)
	if err != nil {
		return err
	}
	_, err = q.store.Put(ctx, j.ID, q.now().Add(retryWait(0)), record)
	return err
}

// next claims a job that is due, with its payload opened. ok is false when
// nothing is due. A record that cannot be read or opened is dropped: it can
// never be sent.
func (q *Queue) next(ctx context.Context) (j job, payload []byte, ok bool, err error) {
	for {
		record, found, err := q.store.Claim(ctx, q.now(), retryLease)
		if err != nil || !found {
			return job{}, nil, false, err
		}
		if err := json.Unmarshal(record, &j); err != nil || j.ID == "" {
			return job{}, nil, false, errors.New("an unreadable retry record was found")
		}
		var env exchangeenvelope.Envelope
		private, _, err := q.keys.Own(ctx)
		if err != nil {
			return job{}, nil, false, err
		}
		if json.Unmarshal(j.Payload, &env) != nil {
			_ = q.store.Done(ctx, j.ID)
			continue
		}
		payload, err = exchangeenvelope.Open(private, q.binding(j), env)
		if err != nil {
			_ = q.store.Done(ctx, j.ID)
			continue
		}
		return j, payload, true, nil
	}
}

// retry schedules the job again, or drops it when it is a day old. gaveUp
// reports the second.
func (q *Queue) retry(ctx context.Context, j job) (gaveUp bool, err error) {
	if q.now().Sub(time.Unix(j.FirstAt, 0)) >= RetryGiveUp {
		return true, q.store.Done(ctx, j.ID)
	}
	j.Attempts++
	record, err := json.Marshal(j)
	if err != nil {
		return false, err
	}
	return false, q.store.Reschedule(ctx, j.ID, q.now().Add(retryWait(j.Attempts)), record)
}

func (q *Queue) done(ctx context.Context, j job) error { return q.store.Done(ctx, j.ID) }

// retryWait is the wait before attempt n+1: 30 s, doubled each time, an hour at most.
func retryWait(attempts int) time.Duration {
	wait := retryFirstWait
	for i := 0; i < attempts && wait < retryMaxWait; i++ {
		wait *= 2
	}
	if wait > retryMaxWait {
		wait = retryMaxWait
	}
	return wait
}

// redisStore keeps jobs in the exchange's Redis: a hash of records and a
// sorted set of due times.
type redisStore struct{ client *redis.Client }

// NewRedisStore keeps the queue in the Redis at addr; the password is
// REDIS_PASSWORD, as for the cache plugin.
func NewRedisStore(addr string) Store {
	return &redisStore{client: redis.NewClient(&redis.Options{Addr: addr, Password: os.Getenv("REDIS_PASSWORD")})}
}

// NewStoreFor keeps the queue through an existing client.
func NewStoreFor(client *redis.Client) Store { return &redisStore{client: client} }

func (r *redisStore) Put(ctx context.Context, id string, due time.Time, record []byte) (bool, error) {
	created, err := r.client.HSetNX(ctx, retryJobsKey, id, record).Result()
	if err != nil || !created {
		return false, err
	}
	return true, r.client.ZAdd(ctx, retryKey, redis.Z{Score: float64(due.Unix()), Member: id}).Err()
}

// claimScript takes the first due id and pushes its due time out by the lease,
// in one step, so two workers never take the same job.
var claimScript = redis.NewScript(`
local ids = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1], 'LIMIT', 0, 1)
if #ids == 0 then return false end
redis.call('ZADD', KEYS[1], ARGV[2], ids[1])
return ids[1]`)

func (r *redisStore) Claim(ctx context.Context, now time.Time, lease time.Duration) ([]byte, bool, error) {
	for {
		id, err := claimScript.Run(ctx, r.client, []string{retryKey}, now.Unix(), now.Add(lease).Unix()).Text()
		if errors.Is(err, redis.Nil) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		record, err := r.client.HGet(ctx, retryJobsKey, id).Bytes()
		if errors.Is(err, redis.Nil) {
			// A due time with no record: nothing to send.
			_ = r.client.ZRem(ctx, retryKey, id).Err()
			continue
		}
		if err != nil {
			return nil, false, err
		}
		return record, true, nil
	}
}

func (r *redisStore) Reschedule(ctx context.Context, id string, due time.Time, record []byte) error {
	if err := r.client.HSet(ctx, retryJobsKey, id, record).Err(); err != nil {
		return err
	}
	return r.client.ZAdd(ctx, retryKey, redis.Z{Score: float64(due.Unix()), Member: id}).Err()
}

func (r *redisStore) Done(ctx context.Context, id string) error {
	if err := r.client.ZRem(ctx, retryKey, id).Err(); err != nil {
		return err
	}
	return r.client.HDel(ctx, retryJobsKey, id).Err()
}
