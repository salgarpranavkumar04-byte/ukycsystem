package trust

import (
	"encoding/base64"
	"fmt"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/institution"
	"ukyc/services/api-gateway/internal/domain/signingkey"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Projection is what a registry's entries say about its institutions and their
// keys, rebuilt from the entries alone. The institutions and signing_keys
// tables are this, materialised; a test rebuilds both and compares.
type Projection struct {
	Institutions map[uuid.UUID]InstitutionRow
	Keys         map[string]KeyRow
}

// Project replays a registry's entries, in order, and refuses a log whose
// entries do not follow from one another:
//
//   - a status change must start where the last one ended, and every key
//     transition must be legal in §30.2;
//   - every KEY_REGISTERED must carry a valid proof of possession, a valid
//     co-signature by its institution's admin key, and — when the institution
//     had an ACTIVE key of the purpose at that position — that key's continuity
//     signature;
//   - an institution revokes its own key only with its admin key's co-signature;
//   - no position has two ACTIVE keys for one institution and purpose.
//
// So a key the registry operator slipped in without Bank A's admin key is not
// just unapproved: the log that contains it does not project.
func Project(entries []Entry) (Projection, error) {
	p := Projection{Institutions: map[uuid.UUID]InstitutionRow{}, Keys: map[string]KeyRow{}}
	publicKeys := map[string]string{} // base64url public key → key id, admin keys included
	for _, e := range entries {
		var err error
		switch e.Type {
		case EntryInstitutionRegistered, EntryInstitutionStatusChanged, EntryInstitutionCapabilityChanged:
			err = p.institutionEntry(e, publicKeys)
		case EntryKeyRegistered:
			err = p.keyRegistered(e, publicKeys)
		case EntryKeyActivated, EntryKeyRejected, EntryKeyRetiring, EntryKeyRetired, EntryKeyRevoked:
			err = p.keyTransition(e)
		}
		if err != nil {
			return Projection{}, err
		}
	}
	return p, nil
}

// ProjectInstitutions rebuilds every institution's state and capabilities from
// a registry's entries alone.
func ProjectInstitutions(entries []Entry) (map[uuid.UUID]InstitutionRow, error) {
	p, err := Project(entries)
	return p.Institutions, err
}

// ProjectKeys rebuilds every institution key from a registry's entries alone.
func ProjectKeys(entries []Entry) (map[string]KeyRow, error) {
	p, err := Project(entries)
	return p.Keys, err
}

func (p *Projection) institutionEntry(e Entry, publicKeys map[string]string) error {
	switch e.Type {
	case EntryInstitutionRegistered:
		var b InstitutionRegisteredBody
		if err := strictBody(e, &b); err != nil {
			return err
		}
		id, err := uuid.Parse(b.InstitutionID)
		if err != nil {
			return fmt.Errorf("entry %d: institution id: %w", e.LogSeq, err)
		}
		if _, dup := p.Institutions[id]; dup {
			return fmt.Errorf("entry %d: institution %s registered twice", e.LogSeq, id)
		}
		pub, _ := base64.RawURLEncoding.DecodeString(b.AdminPublicKey)
		p.Institutions[id] = InstitutionRow{ID: id, State: institution.StateRegistered, Environment: b.Environment,
			LegalEntityRef: b.LegalEntityRef, DisplayName: b.DisplayName, AdminKeyID: b.AdminKeyID, AdminPublicKey: pub,
			RegisteredLogSeq: e.LogSeq, LastLogSeq: e.LogSeq}
		publicKeys[b.AdminPublicKey] = b.AdminKeyID
	case EntryInstitutionStatusChanged:
		var b InstitutionStatusChangedBody
		if err := strictBody(e, &b); err != nil {
			return err
		}
		id, _ := uuid.Parse(b.InstitutionID)
		v, ok := p.Institutions[id]
		if !ok {
			return fmt.Errorf("entry %d: status change for unregistered institution %s", e.LogSeq, id)
		}
		if string(v.State) != b.From {
			return fmt.Errorf("entry %d: institution %s moves from %s, but the log has it %s", e.LogSeq, id, b.From, v.State)
		}
		v.State, v.LastLogSeq = institution.State(b.To), e.LogSeq
		if v.State == institution.StateRevoked {
			v.CanIssue, v.CanRely = false, false
		}
		p.Institutions[id] = v
	case EntryInstitutionCapabilityChanged:
		var b InstitutionCapabilityChangedBody
		if err := strictBody(e, &b); err != nil {
			return err
		}
		id, _ := uuid.Parse(b.InstitutionID)
		v, ok := p.Institutions[id]
		if !ok {
			return fmt.Errorf("entry %d: capability change for unregistered institution %s", e.LogSeq, id)
		}
		v.CanIssue, v.CanRely, v.LastLogSeq = b.CanIssue, b.CanRely, e.LogSeq
		p.Institutions[id] = v
	}
	return nil
}

// active is an institution's ACTIVE key of a purpose at this point in the log.
func (p *Projection) active(institutionID uuid.UUID, purpose signing.Purpose) *KeyRow {
	for _, k := range p.Keys {
		if k.InstitutionID == institutionID && k.Purpose == purpose && k.State == signingkey.StateActive {
			k := k
			return &k
		}
	}
	return nil
}

func (p *Projection) keyRegistered(e Entry, publicKeys map[string]string) error {
	var b KeyRegisteredBody
	if err := strictBody(e, &b); err != nil {
		return err
	}
	r := b.Record
	pub, err := r.check(e.RegistryID)
	if err != nil {
		return fmt.Errorf("entry %d: %w", e.LogSeq, err)
	}
	instID, _ := uuid.Parse(r.InstitutionID)
	v, ok := p.Institutions[instID]
	switch {
	case !ok:
		return fmt.Errorf("entry %d: key %s for unregistered institution %s", e.LogSeq, r.KeyID, instID)
	case !registrableInstitution(v.State):
		return fmt.Errorf("entry %d: key %s registered while institution %s is %s", e.LogSeq, r.KeyID, instID, v.State)
	case r.Environment != v.Environment:
		return fmt.Errorf("entry %d: a %s key for a %s institution", e.LogSeq, r.Environment, v.Environment)
	}
	if _, dup := p.Keys[r.KeyID]; dup {
		return fmt.Errorf("entry %d: key %s registered twice", e.LogSeq, r.KeyID)
	}
	if other, dup := publicKeys[r.PublicKey]; dup {
		return fmt.Errorf("entry %d: key %s reuses the public key of %s", e.LogSeq, r.KeyID, other)
	}
	if err := verifyRegistration(b, v.AdminKeyID, v.AdminPublicKey, p.active(instID, signing.Purpose(r.Purpose)), true); err != nil {
		return fmt.Errorf("entry %d: key %s: %w", e.LogSeq, r.KeyID, err)
	}
	if r.PreviousKeyID != "" {
		prev, ok := p.Keys[r.PreviousKeyID]
		if !ok || prev.InstitutionID != instID || string(prev.Purpose) != r.Purpose {
			return fmt.Errorf("entry %d: key %s replaces %s, which is not its institution's %s key", e.LogSeq, r.KeyID, r.PreviousKeyID, r.Purpose)
		}
	}
	validUntil, _ := time.Parse(time.RFC3339, r.ValidUntil)
	p.Keys[r.KeyID] = KeyRow{
		ID: keyRowID(e.RegistryID, r.KeyID), InstitutionID: instID, KeyID: r.KeyID, Purpose: signing.Purpose(r.Purpose),
		PublicKey: pub, Environment: r.Environment, State: signingkey.StateRegistered, PreviousKeyID: r.PreviousKeyID,
		ValidUntil: validUntil, RegisteredLogSeq: e.LogSeq, LastLogSeq: e.LogSeq,
	}
	publicKeys[r.PublicKey] = r.KeyID
	return nil
}

// keyTransition applies one lifecycle entry to a key, through the §30.2
// machine, so an entry the machine would refuse makes the log not project.
func (p *Projection) keyTransition(e Entry) error {
	var (
		keyID, instID string
		trigger       fsm.Trigger
		apply         func(k *KeyRow) error
	)
	switch e.Type {
	case EntryKeyActivated, EntryKeyRejected:
		var b KeyDecisionBody
		if err := strictBody(e, &b); err != nil {
			return err
		}
		keyID, instID = b.KeyID, b.InstitutionID
		if e.Type == EntryKeyActivated {
			trigger = signingkey.TriggerActivate
			apply = func(k *KeyRow) error {
				if v := p.Institutions[k.InstitutionID]; v.State != institution.StateActive {
					return fmt.Errorf("activated while its institution is %s", v.State)
				}
				if a := p.active(k.InstitutionID, k.Purpose); a != nil {
					return fmt.Errorf("activated while %s is still ACTIVE", a.KeyID)
				}
				k.ActivatedLogSeq = e.LogSeq
				return nil
			}
		} else {
			trigger = signingkey.TriggerReject
			apply = func(k *KeyRow) error { k.RejectedLogSeq = e.LogSeq; return nil }
		}
	case EntryKeyRetiring, EntryKeyRetired:
		var b KeyRetirementBody
		if err := strictBody(e, &b); err != nil {
			return err
		}
		keyID, instID = b.KeyID, b.InstitutionID
		if e.Type == EntryKeyRetiring {
			trigger = signingkey.TriggerBeginRetiring
			apply = func(k *KeyRow) error {
				// A key retires only for the successor its institution's
				// co-signed registration named as replacing it.
				s, ok := p.Keys[b.SuccessorKeyID]
				if !ok || s.PreviousKeyID != k.KeyID || s.State != signingkey.StateRegistered {
					return fmt.Errorf("retiring for %q, which is not a registered successor of it", b.SuccessorKeyID)
				}
				k.SuccessorKeyID, k.RetiringLogSeq = b.SuccessorKeyID, e.LogSeq
				return nil
			}
		} else {
			trigger = signingkey.TriggerRetire
			apply = func(k *KeyRow) error {
				if b.SuccessorKeyID != k.SuccessorKeyID {
					return fmt.Errorf("retired for %q, but retiring named %q", b.SuccessorKeyID, k.SuccessorKeyID)
				}
				k.RetiredLogSeq = e.LogSeq
				return nil
			}
		}
	case EntryKeyRevoked:
		var b KeyRevokedBody
		if err := strictBody(e, &b); err != nil {
			return err
		}
		keyID, instID, trigger = b.Record.KeyID, b.Record.InstitutionID, signingkey.TriggerRevoke
		apply = func(k *KeyRow) error {
			if err := p.revocationAllowed(e, b, *k); err != nil {
				return err
			}
			k.RevocationReason, k.CompromisedSinceLogSeq, k.RevokedLogSeq = b.Record.RevocationReason, b.Record.CompromisedSinceLogSeq, e.LogSeq
			return nil
		}
	}
	k, ok := p.Keys[keyID]
	if !ok || k.InstitutionID.String() != instID {
		return fmt.Errorf("entry %d: %s for unknown key %s", e.LogSeq, e.Type, keyID)
	}
	tr, err := signingkey.Machine.Find(k.State, trigger)
	if err != nil {
		return fmt.Errorf("entry %d: %s for key %s: %w", e.LogSeq, e.Type, keyID, err)
	}
	if err := apply(&k); err != nil {
		return fmt.Errorf("entry %d: key %s %w", e.LogSeq, keyID, err)
	}
	k.State, k.LastLogSeq = tr.To, e.LogSeq
	p.Keys[keyID] = k
	return nil
}

// revocationAllowed checks who revoked a key, and why.
func (p *Projection) revocationAllowed(e Entry, b KeyRevokedBody, k KeyRow) error {
	r := b.Record
	if r.RegistryID != e.RegistryID {
		return fmt.Errorf("revoked by a record for registry %q", r.RegistryID)
	}
	compromised := r.RevocationReason == RevocationCompromised
	if compromised != (r.CompromisedSinceLogSeq != 0) {
		return fmt.Errorf("names compromised_since_log_seq %d for reason %s", r.CompromisedSinceLogSeq, r.RevocationReason)
	}
	if compromised && (r.CompromisedSinceLogSeq < k.RegisteredLogSeq || r.CompromisedSinceLogSeq >= e.LogSeq) {
		return fmt.Errorf("compromised from %d, outside its registration (%d) and revocation (%d)", r.CompromisedSinceLogSeq, k.RegisteredLogSeq, e.LogSeq)
	}
	v := p.Institutions[k.InstitutionID]
	switch b.InitiatedBy {
	case InitiatedByInstitution:
		switch r.RevocationReason {
		case RevocationSuperseded, RevocationCompromised, RevocationAdministrative:
		default:
			return fmt.Errorf("revoked by its institution for reason %s", r.RevocationReason)
		}
		if b.AdminKeyID != v.AdminKeyID {
			return fmt.Errorf("revocation co-signed by %q, not the institution's admin key", b.AdminKeyID)
		}
		signed, err := r.Cosign(v.AdminKeyID)
		if err != nil {
			return err
		}
		sig, _ := base64.RawURLEncoding.DecodeString(b.AdminSignature)
		return verifyWith(v.AdminKeyID, signing.PurposeInstitutionAdmin, v.AdminPublicKey, signing.CtxInstitutionCosign,
			signed, sig, ReasonCosignInvalid, "revocation co-signature")
	case InitiatedByGovernance:
		switch {
		case r.RevocationReason == RevocationCompromised:
		case r.RevocationReason == RevocationInstitutionRevoked && v.State == institution.StateRevoked:
		default:
			return fmt.Errorf("revoked by governance for reason %s while its institution is %s", r.RevocationReason, v.State)
		}
		if b.AdminSignature != "" {
			return fmt.Errorf("a governance revocation carries an admin signature")
		}
		return nil
	}
	return fmt.Errorf("revoked by %q", b.InitiatedBy)
}
