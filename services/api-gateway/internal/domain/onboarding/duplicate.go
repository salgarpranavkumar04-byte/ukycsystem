package onboarding

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// DuplicateProviderID identifies the core duplicate check.
const DuplicateProviderID = "core-duplicate-check"

// ReasonDuplicateBlock is the duplicate check's FAIL reason.
const ReasonDuplicateBlock = identityblock.ReasonDuplicateBlock

// DuplicateProvider answers DUPLICATE_CHECK: does the institution already hold
// a block for this person? It is a core rule over the institution's own index,
// run through the worker like any check so it gets the same leases and retries.
//
// For a new customer it does more than look: it reserves the person for the
// session's provisional block (identityblock.Blocks.Reserve), so that of two
// sessions for one person checked at the same moment, exactly one passes. A
// check that only looked would let both pass, both be decided VERIFIED, and
// one then fail to activate — a VERIFIED decision nothing could apply.
type DuplicateProvider struct {
	db        DB
	records   *ovd.Records
	blocks    *identityblock.Blocks
	principal string
}

// NewDuplicateProvider builds the provider.
func NewDuplicateProvider(db DB, records *ovd.Records, blocks *identityblock.Blocks, principal string) (*DuplicateProvider, error) {
	if db == nil || records == nil || blocks == nil || principal == "" {
		return nil, errors.New("onboarding: the duplicate check needs a database, records, blocks and a principal")
	}
	return &DuplicateProvider{db: db, records: records, blocks: blocks, principal: principal}, nil
}

// ID implements verification.Provider.
func (p *DuplicateProvider) ID() string { return DuplicateProviderID }

// Provenance implements verification.Provider. Refined per finding to the
// primary document's class: a duplicate check over stand-in documents is
// stand-in evidence.
func (p *DuplicateProvider) Provenance() verification.Provenance {
	return verification.Provenance{
		ProviderID: DuplicateProviderID, ProviderVersion: "core-1.0.0",
		ProviderClass: verification.ClassUnvalidatedModel, ThresholdsVersion: "duplicate-rules-v1",
	}
}

// Evaluate implements verification.Provider.
func (p *DuplicateProvider) Evaluate(ctx context.Context, req verification.ProviderRequest) (verification.Finding, error) {
	docs, err := verifiedDocuments(ctx, p.db, p.records, p.principal, req.TenantID, req.InstitutionID, req.SessionID)
	if err != nil {
		return verification.Finding{}, err
	}
	if len(docs) == 0 {
		return verification.Finding{}, verification.Permanent(fmt.Errorf("onboarding: session %s has no verified document", req.SessionID))
	}
	primary := docs[0]

	var (
		class    string
		subtype  string
		ownBlock *uuid.UUID
	)
	if err := p.db.QueryRow(ctx, `
		SELECT o.source_provider_class, s.subtype, s.block_id
		  FROM ovd_records o JOIN verification_sessions s ON s.session_id = o.session_id
		 WHERE o.ovd_id = $1`, primary.id).Scan(&class, &subtype, &ownBlock); err != nil {
		return verification.Finding{}, fmt.Errorf("onboarding: read document class: %w", err)
	}

	claims, lookup, _ := sessionClaims(docs)
	reserve := identityblock.ReserveRequest{
		TenantID: req.TenantID, InstitutionID: req.InstitutionID, Lookup: lookup, Claims: claims,
		CommandID: reserveCommand(req.SessionID),
	}
	if ownBlock != nil {
		reserve.BlockID = *ownBlock
	}
	var conflict *identityblock.Conflict
	if subtype == "INITIAL" && ownBlock != nil {
		conflict, err = p.blocks.Reserve(ctx, reserve)
	} else {
		// A refresh already holds its own block; a duplicate is a different one.
		conflict, err = p.blocks.ClassifyExisting(ctx, reserve)
	}
	if err != nil {
		return verification.Finding{}, err
	}

	prov := p.Provenance()
	prov.ProviderClass = verification.ProviderClass(class)
	input := sha256.Sum256([]byte(req.SessionID.String() + "|" + primary.id.String()))
	f := verification.Finding{
		Result: verification.ResultPass, Provenance: prov, InputDigest: input[:],
		ObservedAt: time.Now().Add(-time.Second), ValidFor: 24 * time.Hour,
	}
	if conflict != nil {
		f.Result, f.ReasonCodes = verification.ResultFail, []string{ReasonDuplicateBlock, string(conflict.Kind)}
	}
	return f, nil
}

// reserveCommand is the one command a session reserves its person under, from
// whichever step gets there first.
func reserveCommand(sessionID uuid.UUID) string {
	return "onboarding:" + sessionID.String() + ":reserve-subject"
}

func serviceAuthz(principal string, institutionID, sessionID uuid.UUID) keyprovider.DecryptAuthorization {
	return keyprovider.DecryptAuthorization{
		Principal: principal, PrincipalKind: keyprovider.KindService, InstitutionID: institutionID.String(),
		PurposeOfUse: keyprovider.UseVerificationProcessing, BasisRef: sessionID.String(),
	}
}
