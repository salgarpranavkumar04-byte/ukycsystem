package agent

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
)

// LogRecord is one line of the agent's signing log: what was signed, for whom,
// and the hash chaining it to the line before (§20.3). It holds the digest of
// the signed object, never the object — an institution's log must not become a
// copy of its customers' credentials.
type LogRecord struct {
	Counter     int64  `json:"counter"`
	Time        string `json:"time"`
	Ctx         string `json:"ctx"`
	KeyID       string `json:"key_id"`
	ObjectHash  string `json:"object_sha256"`
	JobID       string `json:"job_id"`
	RequestID   string `json:"request_id"`
	RequestedBy string `json:"requested_by"`
	// ApprovalID ties a signature to the institution approval it was taken
	// under, so reconciliation can ask not only "did we issue this?" but
	// "under which permission?". Omitted where the agent requires none, which
	// leaves older records' hashes unchanged.
	ApprovalID string `json:"approval_id,omitempty"`
	PrevHash   string `json:"prev_hash"`
	Hash       string `json:"hash,omitempty"`
}

// SigningLog is an append-only, hash-chained JSONL file on the agent's volume.
// Exported to the institution and reconciled against the registry: a signature
// with no entry or receipt, or an entry with no signature, is a key-compromise
// indicator (§20.3, T-SIG-15).
type SigningLog struct {
	mu      sync.Mutex
	path    string
	counter int64
	prev    string
}

var genesisHash = base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))

// OpenSigningLog opens or creates a signing log, verifying the chain already
// in it. A log that does not verify stops the agent: it would otherwise keep
// appending to a record nobody can trust.
func OpenSigningLog(path string) (*SigningLog, error) {
	l := &SigningLog{path: path, prev: genesisHash}
	records, err := ReadSigningLog(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := VerifySigningLog(records); err != nil {
		return nil, err
	}
	if n := len(records); n > 0 {
		l.counter, l.prev = records[n-1].Counter, records[n-1].Hash
	}
	return l, nil
}

// Records returns up to limit records after a counter, for export. It reads
// under the log's lock, so it never sees half an append.
func (l *SigningLog) Records(after int64, limit int) ([]LogRecord, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	all, err := ReadSigningLog(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return []LogRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []LogRecord{}
	for _, r := range all {
		if r.Counter > after && len(out) < limit {
			out = append(out, r)
		}
	}
	return out, nil
}

// Append records a signature, durably, before it is returned to the caller.
func (l *SigningLog) Append(r LogRecord) (LogRecord, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r.Counter = l.counter + 1
	r.Time = time.Now().UTC().Format(time.RFC3339Nano)
	r.PrevHash = l.prev
	r.Hash = ""
	hash, err := recordHash(r)
	if err != nil {
		return LogRecord{}, err
	}
	r.Hash = hash
	line, err := json.Marshal(r)
	if err != nil {
		return LogRecord{}, err
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return LogRecord{}, fmt.Errorf("agent: open signing log: %w", err)
	}
	_, werr := f.Write(append(line, '\n'))
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		return LogRecord{}, fmt.Errorf("agent: write signing log: %w", err)
	}
	l.counter, l.prev = r.Counter, r.Hash
	return r, nil
}

func recordHash(r LogRecord) (string, error) {
	r.Hash = ""
	b, err := canonjson.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// ReadSigningLog reads every record of a signing log.
func ReadSigningLog(path string) ([]LogRecord, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the agent's own log
	if err != nil {
		return nil, err
	}
	var out []LogRecord
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var r LogRecord
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, fmt.Errorf("agent: signing log line %d: %w", len(out)+1, err)
		}
		out = append(out, r)
	}
	return out, sc.Err()
}

// ErrSigningLogBroken means a signing log's chain does not verify.
var ErrSigningLogBroken = errors.New("agent: the signing log's chain does not verify")

// VerifySigningLog checks counters and the hash chain.
func VerifySigningLog(records []LogRecord) error {
	prev := genesisHash
	for i, r := range records {
		if r.Counter != int64(i+1) {
			return fmt.Errorf("%w: record %d has counter %d", ErrSigningLogBroken, i+1, r.Counter)
		}
		if r.PrevHash != prev {
			return fmt.Errorf("%w: record %d does not chain", ErrSigningLogBroken, r.Counter)
		}
		want, err := recordHash(r)
		if err != nil {
			return err
		}
		if want != r.Hash {
			return fmt.Errorf("%w: record %d was altered", ErrSigningLogBroken, r.Counter)
		}
		prev = r.Hash
	}
	return nil
}
