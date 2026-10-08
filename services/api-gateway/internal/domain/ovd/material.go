package ovd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/envelope"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// BlobStore holds ciphertext by reference. It never receives plaintext.
type BlobStore interface {
	Put(ctx context.Context, r io.Reader) (ref string, n int64, err error)
	Open(ctx context.Context, ref string) (io.ReadCloser, error)
	Delete(ctx context.Context, ref string) error
}

// DB is what the OVD services need from the database outside a unit.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Materials stages and purges raw document bytes.
type Materials struct {
	app     *applier.Applier
	db      DB
	keys    keyprovider.KeyProvider
	digests *digest.Keyring
	blobs   BlobStore
	actorID string
}

// NewMaterials builds the service.
func NewMaterials(app *applier.Applier, db DB, keys keyprovider.KeyProvider, digests *digest.Keyring, blobs BlobStore, actorID string) (*Materials, error) {
	if app == nil || db == nil || keys == nil || digests == nil || blobs == nil {
		return nil, errors.New("ovd: materials need an applier, a database, a key provider, a keyring and a blob store")
	}
	if strings.TrimSpace(actorID) == "" {
		return nil, errors.New("ovd: materials need a service identity")
	}
	return &Materials{app: app, db: db, keys: keys, digests: digests, blobs: blobs, actorID: actorID}, nil
}

// StageRequest describes an upload or fetch to store.
type StageRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	SessionID     uuid.UUID
	ContentType   string
	Content       io.Reader
	CommandID     string
}

// materialObjectType names raw material in AADs and unwrap authorizations.
const materialObjectType = "raw_document_material"

// Stage encrypts content into the blob store and records it.
//
// Plaintext exists only in memory, one 64 KiB chunk at a time: the stream is
// sealed on its way to the blob store, so nothing unencrypted is ever written
// to disk (story P1.3/S8). The row is inserted only after the whole stream is
// stored and the data key wrapped; a failure anywhere before that leaves no row
// and removes the blob, so there is never a record pointing at bytes that are
// not there, or bytes nothing records.
func (m *Materials) Stage(ctx context.Context, req StageRequest) (uuid.UUID, error) {
	if req.Content == nil || strings.TrimSpace(req.ContentType) == "" {
		return uuid.Nil, errors.New("ovd: staging needs content and a content type")
	}

	materialID := uuid.Must(uuid.NewV7())
	dekID := "dek_" + uuid.NewString()

	dek, err := envelope.NewDEK()
	if err != nil {
		return uuid.Nil, err
	}
	defer zero(dek)

	aad := envelope.DataAAD{
		TenantID: req.TenantID.String(), InstitutionID: req.InstitutionID.String(),
		ObjectType: materialObjectType, ObjectID: materialID.String(),
		Field: "content", SchemaVersion: 1, DEKID: dekID,
	}

	// Seal on one side of a pipe, store on the other. The digest of the
	// plaintext is taken on the way through, never from a copy at rest.
	sum := sha256.New()
	pr, pw := io.Pipe()
	sealErr := make(chan error, 1)
	go func() {
		err := envelope.SealStream(dek, aad, io.TeeReader(req.Content, sum), pw)
		_ = pw.CloseWithError(err)
		sealErr <- err
	}()

	ref, n, putErr := m.blobs.Put(ctx, pr)
	_ = pr.CloseWithError(putErr)
	if err := <-sealErr; err != nil {
		m.cleanup(ctx, ref)
		return uuid.Nil, fmt.Errorf("ovd: encrypt upload: %w", err)
	}
	if putErr != nil {
		m.cleanup(ctx, ref)
		return uuid.Nil, fmt.Errorf("ovd: store upload: %w", putErr)
	}

	keyed, _, err := m.digests.Index(req.InstitutionID.String(), "raw_material", sumBytes(sum))
	if err != nil {
		m.cleanup(ctx, ref)
		return uuid.Nil, err
	}

	wrapped, err := m.keys.WrapDEK(ctx, req.InstitutionID.String(), keyprovider.PurposeDocument, dekID, dek)
	if err != nil {
		m.cleanup(ctx, ref)
		return uuid.Nil, fmt.Errorf("ovd: wrap data key: %w", err)
	}

	var recorded uuid.UUID
	err = m.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		res, err := applier.CreateIn(ctx, u, applier.Creation[MaterialState]{
			Machine: MaterialMachine, Table: "raw_document_materials", IDColumn: "material_id",
			ID: materialID, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
			Command: m.command(TriggerStage, req.CommandID),
			Insert: func(ctx context.Context, tx pgx.Tx, state MaterialState) error {
				if err := insertWrappedDEK(ctx, tx, req.InstitutionID, wrapped); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `
					INSERT INTO raw_document_materials (material_id, tenant_id, institution_id, session_id,
						blob_ref, dek_id, ciphertext_bytes, content_type, material_digest_hmac, state)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
					materialID, req.TenantID, req.InstitutionID, req.SessionID,
					ref, dekID, n, req.ContentType, keyed, string(state))
				return err
			},
		})
		recorded = res.AggregateID
		return err
	})

	switch {
	case err == nil && recorded == materialID:
		return materialID, nil
	case err == nil:
		// A replayed command: the original run stored its own blob. Ours is a
		// duplicate nothing will ever reference.
		m.cleanup(ctx, ref)
		return recorded, nil
	case isUniqueViolation(err, "raw_document_materials_upload_unique"):
		// The same bytes, uploaded again under a different command. One copy is
		// enough; hand back the one already recorded.
		m.cleanup(ctx, ref)
		var existing uuid.UUID
		if lookupErr := m.db.QueryRow(ctx, `
			SELECT material_id FROM raw_document_materials
			 WHERE session_id = $1 AND material_digest_hmac = $2 AND tenant_id = $3`,
			req.SessionID, keyed, req.TenantID).Scan(&existing); lookupErr != nil {
			return uuid.Nil, fmt.Errorf("ovd: find the existing upload: %w", lookupErr)
		}
		return existing, nil
	default:
		m.cleanup(ctx, ref)
		return uuid.Nil, err
	}
}

// ErrPurged means the material's key has been destroyed.
var ErrPurged = errors.New("ovd: this material has been purged; its bytes are unrecoverable")

// ReadAll decrypts a material, under an explicit purpose of use.
func (m *Materials) ReadAll(ctx context.Context, tenantID, materialID uuid.UUID, authz keyprovider.DecryptAuthorization) ([]byte, error) {
	var (
		institutionID uuid.UUID
		ref           string
		state         string
		wrapped       keyprovider.WrappedDEK
		purpose       string
		destroyed     bool
	)
	err := m.db.QueryRow(ctx, `
		SELECT r.institution_id, r.blob_ref, r.state,
		       w.dek_id, w.owner_institution_id, w.purpose, w.kek_id, w.kek_version,
		       w.wrap_nonce, w.wrapped_key, w.destroyed_at IS NOT NULL
		  FROM raw_document_materials r
		  JOIN wrapped_deks w ON w.dek_id = r.dek_id
		 WHERE r.material_id = $1 AND r.tenant_id = $2`, materialID, tenantID).
		Scan(&institutionID, &ref, &state, &wrapped.DEKID, &wrapped.OwnerInstitutionID, &purpose,
			&wrapped.KEKID, &wrapped.KEKVersion, &wrapped.WrapNonce, &wrapped.WrappedKey, &destroyed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fsm.NotFound("material %s does not exist", materialID)
	}
	if err != nil {
		return nil, fmt.Errorf("ovd: load material: %w", err)
	}
	if destroyed || MaterialState(state) == MaterialPurged {
		return nil, ErrPurged
	}
	wrapped.Purpose = keyprovider.KEKPurpose(purpose)

	authz.TenantID = tenantID.String()
	authz.ObjectType = materialObjectType
	authz.ObjectID = materialID.String()

	dek, err := m.keys.UnwrapDEK(ctx, wrapped, authz)
	if err != nil {
		return nil, err
	}
	defer zero(dek)

	blob, err := m.blobs.Open(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("ovd: open material: %w", err)
	}
	defer func() { _ = blob.Close() }()

	aad := envelope.DataAAD{
		TenantID: tenantID.String(), InstitutionID: institutionID.String(),
		ObjectType: materialObjectType, ObjectID: materialID.String(),
		Field: "content", SchemaVersion: 1, DEKID: wrapped.DEKID,
	}
	var out bytes.Buffer
	if err := envelope.OpenStream(dek, aad, blob, &out); err != nil {
		// Discard whatever was decrypted before the failure: a partially
		// authenticated document is not a document.
		return nil, fmt.Errorf("ovd: decrypt material: %w", err)
	}
	return out.Bytes(), nil
}

// Retain keeps material for record-keeping once its session ends.
func (m *Materials) Retain(ctx context.Context, tenantID, materialID uuid.UUID, commandID string) error {
	_, err := applier.Apply(ctx, m.app, m.change(tenantID, materialID, TriggerRetain, commandID, nil))
	return err
}

// RetainUntil keeps material that no block owns — a session that did not
// verify — until a date, after which the retention sweep schedules its purge.
func (m *Materials) RetainUntil(ctx context.Context, tenantID, materialID uuid.UUID, until time.Time, commandID string) error {
	_, err := applier.Apply(ctx, m.app, m.change(tenantID, materialID, TriggerRetain, commandID,
		map[string]any{"retention_until": until}))
	return err
}

// SchedulePurge marks material for crypto-shredding.
func (m *Materials) SchedulePurge(ctx context.Context, tenantID, materialID uuid.UUID, commandID string) error {
	_, err := applier.Apply(ctx, m.app, m.change(tenantID, materialID, TriggerSchedulePurge, commandID, nil))
	return err
}

// Purge deletes the blob, then destroys the data key.
//
// The order matters. Deleting the blob first means a crash between the two
// steps leaves an unrecoverable key for bytes that no longer exist — harmless.
// Destroying the key first would leave bytes that are merely unreadable sitting
// in storage, and "unreadable" relies on the key having truly been destroyed
// everywhere, including backups.
//
// A failed blob delete leaves the material PURGE_PENDING with the attempt
// counted, to be retried; the state machine only reaches PURGED once the
// deletion is confirmed (§30.8).
func (m *Materials) Purge(ctx context.Context, tenantID, materialID uuid.UUID, commandID string) error {
	var (
		ref   string
		dekID string
		state string
	)
	err := m.db.QueryRow(ctx, `
		SELECT blob_ref, dek_id, state FROM raw_document_materials
		 WHERE material_id = $1 AND tenant_id = $2`, materialID, tenantID).Scan(&ref, &dekID, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return fsm.NotFound("material %s does not exist", materialID)
	}
	if err != nil {
		return fmt.Errorf("ovd: load material: %w", err)
	}
	if MaterialState(state) == MaterialPurged {
		return nil
	}
	if MaterialState(state) != MaterialPurgePending {
		return fsm.PreconditionFailed("NOT_SCHEDULED_FOR_PURGE",
			"material %s is %s; only PURGE_PENDING material is purged", materialID, state)
	}

	if err := m.blobs.Delete(ctx, ref); err != nil {
		if _, recErr := m.db.Exec(ctx, `
			UPDATE raw_document_materials
			   SET purge_attempts = purge_attempts + 1, last_purge_error = 'BLOB_DELETE_FAILED'
			 WHERE material_id = $1 AND tenant_id = $2`, materialID, tenantID); recErr != nil {
			return errors.Join(fmt.Errorf("ovd: delete blob: %w", err), recErr)
		}
		return fmt.Errorf("ovd: delete blob (material stays PURGE_PENDING): %w", err)
	}

	change := m.change(tenantID, materialID, TriggerPurge, commandID, map[string]any{
		"purged_at":        applier.Now,
		"last_purge_error": nil,
	})
	change.Effects = func(ctx context.Context, tx pgx.Tx, _ applier.Applied[MaterialState]) error {
		// Crypto-shredding: the wrapped key's bytes go, and with them every way
		// back to the plaintext, including from backups of the blob.
		_, err := tx.Exec(ctx, `
			UPDATE wrapped_deks SET destroyed_at = now(), wrapped_key = ''::bytea
			 WHERE dek_id = $1 AND destroyed_at IS NULL`, dekID)
		return err
	}
	_, err = applier.Apply(ctx, m.app, change)
	return err
}

func (m *Materials) change(tenantID, materialID uuid.UUID, trigger fsm.Trigger, commandID string, cols map[string]any) applier.Change[MaterialState] {
	return applier.Change[MaterialState]{
		Machine: MaterialMachine, Table: "raw_document_materials", IDColumn: "material_id",
		ID: materialID, TenantID: tenantID, Command: m.command(trigger, commandID), Columns: cols,
	}
}

func (m *Materials) command(trigger fsm.Trigger, commandID string) applier.Command {
	return applier.Command{
		Trigger:   trigger,
		Actor:     applier.Actor{Kind: fsm.ActorService, ID: m.actorID},
		CommandID: commandID,
	}
}

// cleanup removes a blob nothing will reference. Best effort: an orphaned
// ciphertext is unreadable without a key that was never recorded.
func (m *Materials) cleanup(ctx context.Context, ref string) {
	if ref == "" {
		return
	}
	_ = m.blobs.Delete(context.WithoutCancel(ctx), ref)
}

func insertWrappedDEK(ctx context.Context, tx pgx.Tx, owner uuid.UUID, w keyprovider.WrappedDEK) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO wrapped_deks (dek_id, owner_institution_id, purpose, kek_id, kek_version, wrap_nonce, wrapped_key)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		w.DEKID, owner, string(w.Purpose), w.KEKID, w.KEKVersion, w.WrapNonce, w.WrappedKey)
	if err != nil {
		return fmt.Errorf("ovd: record wrapped data key: %w", err)
	}
	return nil
}

func isUniqueViolation(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == constraint
}

func sumBytes(h hash.Hash) []byte { return h.Sum(nil) }

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
