package envelope

import (
	"encoding/binary"
	"errors"
	"fmt"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
)

// AAD profiles (docs/phase-1/07-encryption.md §22.4).
const (
	DataAADProfile = "ukyc/aad/data/v1"
	WrapAADProfile = "ukyc/aad/wrap/v1"
)

// DataAAD binds a ciphertext to the exact place it belongs.
//
// Everything here is authenticated but not encrypted, so moving a ciphertext to
// another row, field, object type, tenant or institution makes it fail to open
// rather than silently decrypt somewhere it should not.
//
// The KEK version is deliberately absent. Rotating a KEK rewraps DEKs and must
// leave every existing ciphertext valid; binding the KEK version here would
// mean re-encrypting all data on every rotation.
type DataAAD struct {
	TenantID      string
	InstitutionID string
	ObjectType    string
	ObjectID      string
	Field         string
	SchemaVersion int
	DEKID         string
}

// Bytes renders the canonical AAD.
func (a DataAAD) Bytes() ([]byte, error) {
	if err := a.validate(); err != nil {
		return nil, err
	}
	return canonjson.Marshal(map[string]any{
		"p":              DataAADProfile,
		"tenant_id":      a.TenantID,
		"institution_id": a.InstitutionID,
		"object_type":    a.ObjectType,
		"object_id":      a.ObjectID,
		"field":          a.Field,
		"schema_version": a.SchemaVersion,
		"dek_id":         a.DEKID,
	})
}

func (a DataAAD) validate() error {
	missing := map[string]string{
		"tenant_id":      a.TenantID,
		"institution_id": a.InstitutionID,
		"object_type":    a.ObjectType,
		"object_id":      a.ObjectID,
		"field":          a.Field,
		"dek_id":         a.DEKID,
	}
	for name, v := range missing {
		if v == "" {
			// An empty component is a binding that is not there. Better to fail
			// at seal time than to discover at open time that two rows share an
			// AAD and their ciphertexts are interchangeable.
			return fmt.Errorf("envelope: data AAD needs %s", name)
		}
	}
	if a.SchemaVersion <= 0 {
		return errors.New("envelope: data AAD needs a positive schema version")
	}
	return nil
}

// chunkAAD extends the data AAD with a chunk's position, so a chunk cannot be
// reordered, dropped or appended to.
func chunkAAD(base []byte, index uint32, final bool) []byte {
	out := make([]byte, 0, len(base)+5)
	out = append(out, base...)
	out = binary.BigEndian.AppendUint32(out, index)
	if final {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	return out
}

// WrapAAD binds a wrapped DEK to its owner, purpose and KEK version.
//
// The KEK version *is* bound here: unwrapping under the wrong version must
// fail, and a rewrap produces a new wrap AAD along with new ciphertext for the
// DEK itself.
type WrapAAD struct {
	DEKID              string
	OwnerInstitutionID string
	Purpose            string
	KEKID              string
	KEKVersion         int
}

// Bytes renders the canonical AAD.
func (a WrapAAD) Bytes() ([]byte, error) {
	for name, v := range map[string]string{
		"dek_id":               a.DEKID,
		"owner_institution_id": a.OwnerInstitutionID,
		"purpose":              a.Purpose,
		"kek_id":               a.KEKID,
	} {
		if v == "" {
			return nil, fmt.Errorf("envelope: wrap AAD needs %s", name)
		}
	}
	if a.KEKVersion <= 0 {
		return nil, errors.New("envelope: wrap AAD needs a positive KEK version")
	}

	return canonjson.Marshal(map[string]any{
		"p":                    WrapAADProfile,
		"dek_id":               a.DEKID,
		"owner_institution_id": a.OwnerInstitutionID,
		"purpose":              a.Purpose,
		"kek_id":               a.KEKID,
		"kek_version":          a.KEKVersion,
	})
}
