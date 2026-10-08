package keyprovider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

// Epoch KEKs (P2.9, R-18).
//
// Destroying a data key shreds the live row, but a backup or the WAL still
// holds the wrapped copy, and the KEK that opens it is still there. So a
// restored backup brings purged data back. The fix is to make the KEK itself
// expire: each KEK version is an epoch. New wraps use the current one, live
// data keys are rewrapped forward when the epoch turns, and an old version is
// destroyed once nothing live is wrapped under it and every backup that could
// hold its wraps has aged out. A data key that was destroyed is never
// rewrapped, so whatever copy of it survives anywhere dies with its epoch.

// EpochKeys is a provider whose KEK versions can be turned and retired.
type EpochKeys interface {
	// RotateKEK starts a new epoch and returns its version.
	RotateKEK(ctx context.Context, owner string, purpose KEKPurpose) (int, error)
	// RetireKEKVersionsBelow destroys every version below minVersion. The
	// current version is never retired.
	RetireKEKVersionsBelow(ctx context.Context, owner string, purpose KEKPurpose, minVersion int) error
}

// ErrRetireCurrent refuses to retire the version new wraps use.
var ErrRetireCurrent = errors.New("keyprovider: the current KEK version cannot be retired")

var (
	_ EpochKeys = (*LocalKeyringProvider)(nil)
	_ EpochKeys = (*TransitProvider)(nil)
)

// RotateKEK writes the next version of the owner's key.
func (p *LocalKeyringProvider) RotateKEK(_ context.Context, owner string, purpose KEKPurpose) (int, error) {
	return p.GenerateKEK(owner, purpose)
}

// RetireKEKVersionsBelow removes the key files of every older version.
func (p *LocalKeyringProvider) RetireKEKVersionsBelow(ctx context.Context, owner string, purpose KEKPurpose, minVersion int) error {
	_, current, err := p.CurrentKEK(ctx, owner, purpose)
	if err != nil {
		return err
	}
	if minVersion > current {
		return ErrRetireCurrent
	}
	versions, err := p.versions(owner, purpose)
	if err != nil {
		return err
	}
	for _, v := range versions {
		if v >= minVersion {
			break
		}
		if err := p.DestroyKEK(owner, purpose, v); err != nil {
			return err
		}
	}
	return nil
}

// RetireKEKVersionsBelow stops OpenBao decrypting under the older versions and
// then trims them, which deletes them from the key's own storage. Setting the
// minimum first means a failed trim still leaves the old versions unusable.
// OpenBao trims only below a minimum *encryption* version too; new wraps use
// the latest version regardless, so raising it changes nothing else.
func (p *TransitProvider) RetireKEKVersionsBelow(ctx context.Context, owner string, purpose KEKPurpose, minVersion int) error {
	name, current, err := p.CurrentKEK(ctx, owner, purpose)
	if err != nil {
		return err
	}
	if minVersion > current {
		return ErrRetireCurrent
	}
	if minVersion <= 1 {
		return nil
	}
	if err := p.call(ctx, http.MethodPost, "keys/"+name+"/config",
		map[string]any{"min_decryption_version": minVersion, "min_encryption_version": minVersion}, nil); err != nil {
		return fmt.Errorf("keyprovider: raise the minimum decryption version: %w", err)
	}
	if err := p.call(ctx, http.MethodPost, "keys/"+name+"/trim",
		map[string]any{"min_available_version": minVersion}, nil); err != nil {
		return fmt.Errorf("keyprovider: trim retired versions: %w", err)
	}
	return nil
}
