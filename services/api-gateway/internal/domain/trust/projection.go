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
	// DocumentIssuerKeys are the government keys the log has added, by key id
	// (ADR-027).
	DocumentIssuerKeys map[string]documentIssuerKey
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
//   - no position has two ACTIVE keys for one institution and purpose;
//   - a credential is logged once, only under its issuer's ACTIVE
//     credential_signing key while the issuer is ACTIVE and may issue;
//   - a status list version is anchored only under its issuer's ACTIVE
//     status_signing key, each list's versions increasing;
//   - a government document-issuer key is added once, under a public key no
//     other key holds, and withdrawn only while active.
//
// So a key the registry operator slipped in without Bank A's admin key is not
// just unapproved: the log that contains it does not project.
func Project(entries []Entry) (Projection, error) {
	p := Projection{Institutions: map[uuid.UUID]InstitutionRow{}, Keys: map[string]KeyRow{},
		DocumentIssuerKeys: map[string]documentIssuerKey{}}
	// Every key the registry holds, admin keys included, by public key and by
	// key id: one key, one owner, one purpose.
	held := keyMaterial{publicKeys: map[string]string{}, keyIDs: map[string]bool{}}
	logged := map[string]bool{}
	versions := map[string]int64{}
	for _, e := range entries {
		var err error
		switch e.Type {
		case EntryInstitutionRegistered, EntryInstitutionStatusChanged, EntryInstitutionCapabilityChanged:
			err = p.institutionEntry(e, held)
		case EntryKeyRegistered:
			err = p.keyRegistered(e, held)
		case EntryKeyActivated, EntryKeyRejected, EntryKeyRetiring, EntryKeyRetired, EntryKeyRevoked:
			err = p.keyTransition(e)
		case EntryCredentialLogged:
			err = p.credentialLogged(e, logged)
		case EntryStatusListPublished:
			err = p.statusListPublished(e, versions)
		case EntryDocumentIssuerKeyChanged:
			err = projectDocumentIssuerKey(e, p.DocumentIssuerKeys, held)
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

// keyMaterial is every key id and public key a log has registered so far.
type keyMaterial struct {
	publicKeys map[string]string // base64url public key → key id
	keyIDs     map[string]bool
}

func (m keyMaterial) claim(seq int64, keyID, public string) error {
	if m.keyIDs[keyID] {
		return fmt.Errorf("entry %d: key id %s is already registered", seq, keyID)
	}
	if other, dup := m.publicKeys[public]; dup {
		return fmt.Errorf("entry %d: key %s reuses the public key of %s", seq, keyID, other)
	}
	m.keyIDs[keyID], m.publicKeys[public] = true, keyID
	return nil
}

func (p *Projection) institutionEntry(e Entry, held keyMaterial) error {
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
		if err := held.claim(e.LogSeq, b.AdminKeyID, b.AdminPublicKey); err != nil {
			return err
		}
		pub, _ := base64.RawURLEncoding.DecodeString(b.AdminPublicKey)
		if err := signing.CheckPublicKey(pub); err != nil {
			return fmt.Errorf("entry %d: institution %s's admin key: %w", e.LogSeq, id, err)
		}
		p.Institutions[id] = InstitutionRow{ID: id, State: institution.StateRegistered, Environment: b.Environment,
			LegalEntityRef: b.LegalEntityRef, DisplayName: b.DisplayName, AdminKeyID: b.AdminKeyID, AdminPublicKey: pub,
			RegisteredLogSeq: e.LogSeq, LastLogSeq: e.LogSeq}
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
		if err := selfSuspensionAllowed(e, b, v); err != nil {
			return fmt.Errorf("entry %d: institution %s: %w", e.LogSeq, id, err)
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

func (p *Projection) keyRegistered(e Entry, held keyMaterial) error {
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
	if err := held.claim(e.LogSeq, r.KeyID, r.PublicKey); err != nil {
		return err
	}
	purpose := signing.Purpose(r.Purpose)
	// An admin key is vouched for by the current admin key's co-signature,
	// which verifyRegistration checks; other purposes by their ACTIVE key.
	var predecessor *KeyRow
	if purpose != signing.PurposeInstitutionAdmin {
		predecessor = p.active(instID, purpose)
	}
	if err := verifyRegistration(b, v.AdminKeyID, v.AdminPublicKey, predecessor, true); err != nil {
		return fmt.Errorf("entry %d: key %s: %w", e.LogSeq, r.KeyID, err)
	}
	emergency := false
	if purpose != signing.PurposeInstitutionAdmin {
		if r.PreviousKeyID != "" {
			prev, ok := p.Keys[r.PreviousKeyID]
			if !ok || prev.InstitutionID != instID || string(prev.Purpose) != r.Purpose {
				return fmt.Errorf("entry %d: key %s replaces %s, which is not its institution's %s key", e.LogSeq, r.KeyID, r.PreviousKeyID, r.Purpose)
			}
		}
		emergency = predecessor == nil && p.hadWorkingKey(instID, purpose)
	}
	if b.EmergencyPath != emergency {
		return fmt.Errorf("entry %d: key %s records emergency_path %v, but the log says %v", e.LogSeq, r.KeyID, b.EmergencyPath, emergency)
	}
	validUntil, _ := time.Parse(time.RFC3339, r.ValidUntil)
	p.Keys[r.KeyID] = KeyRow{
		ID: keyRowID(e.RegistryID, r.KeyID), InstitutionID: instID, KeyID: r.KeyID, Purpose: purpose,
		PublicKey: RegisteredKey(pub), Environment: r.Environment, State: signingkey.StateRegistered, PreviousKeyID: r.PreviousKeyID,
		EmergencyDelay: b.EmergencyDelay,
		ValidUntil:     validUntil, RegisteredLogSeq: e.LogSeq, LastLogSeq: e.LogSeq, EmergencyPath: emergency, LastEntryHash: e.EntryHash,
	}
	return nil
}

// hadWorkingKey reports whether an institution has had an activated key of a
// purpose at this point in the log.
func (p *Projection) hadWorkingKey(institutionID uuid.UUID, purpose signing.Purpose) bool {
	for _, k := range p.Keys {
		if k.InstitutionID == institutionID && k.Purpose == purpose && k.ActivatedLogSeq != 0 {
			return true
		}
	}
	return false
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
				if k.EmergencyPath && e.LogSeq < k.RegisteredLogSeq+k.EmergencyDelay {
					return fmt.Errorf("activated at %d, on the emergency path, before position %d",
						e.LogSeq, k.RegisteredLogSeq+k.EmergencyDelay)
				}
				if k.Purpose == signing.PurposeInstitutionAdmin {
					// The institution's co-signatures are this key's from here.
					v := p.Institutions[k.InstitutionID]
					if k.PreviousKeyID != v.AdminKeyID {
						return fmt.Errorf("activated as admin key replacing %s, but the institution's admin key is %s", k.PreviousKeyID, v.AdminKeyID)
					}
					adminPub, err := k.Signing()
					if err != nil {
						return err
					}
					v.AdminKeyID, v.AdminPublicKey = k.KeyID, adminPub
					p.Institutions[k.InstitutionID] = v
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
	k.State, k.LastLogSeq, k.LastEntryHash = tr.To, e.LogSeq, e.EntryHash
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
	if k.Purpose == signing.PurposeInstitutionAdmin && k.KeyID == v.AdminKeyID && r.RevocationReason != RevocationInstitutionRevoked {
		return fmt.Errorf("revoked while it is the institution's admin key")
	}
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

// selfSuspensionAllowed checks a status change the institution made itself: a
// suspension only, from the position it names, co-signed by its admin key.
func selfSuspensionAllowed(e Entry, b InstitutionStatusChangedBody, v InstitutionRow) error {
	switch b.InitiatedBy {
	case "":
		if b.AdminSignature != "" || b.AdminKeyID != "" || b.AfterLogSeq != 0 {
			return fmt.Errorf("a governance decision carries an institution's co-signature")
		}
		return nil
	case InitiatedByInstitution:
	default:
		return fmt.Errorf("status changed by %q", b.InitiatedBy)
	}
	switch {
	case b.From != string(institution.StateActive) || b.To != string(institution.StateSuspended):
		return fmt.Errorf("an institution may only suspend itself, not move %s to %s", b.From, b.To)
	case b.AfterLogSeq != v.LastLogSeq:
		return fmt.Errorf("its suspension request names position %d, but its latest is %d", b.AfterLogSeq, v.LastLogSeq)
	case b.AdminKeyID != v.AdminKeyID:
		return fmt.Errorf("its suspension is co-signed by %q, not its admin key", b.AdminKeyID)
	}
	signed, err := SuspensionRecord{RegistryID: e.RegistryID, InstitutionID: b.InstitutionID, ReasonCode: b.ReasonCode,
		AfterLogSeq: b.AfterLogSeq}.Cosign(v.AdminKeyID)
	if err != nil {
		return err
	}
	sig, _ := base64.RawURLEncoding.DecodeString(b.AdminSignature)
	return verifyWith(v.AdminKeyID, signing.PurposeInstitutionAdmin, v.AdminPublicKey, signing.CtxInstitutionCosign,
		signed, sig, ReasonCosignInvalid, "suspension co-signature")
}
