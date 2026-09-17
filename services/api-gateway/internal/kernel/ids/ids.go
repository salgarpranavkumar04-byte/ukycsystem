// Package ids provides type-safe, prefixed domain identifiers.
//
// Every aggregate gets its own Go type, so passing a session id where a check
// id is expected does not compile. Externally an id reads as
// "<prefix>_<26 Crockford base32 characters>", for example
// "vs_01J9F8M2K3P4Q5R6S7T8V9W0XY". Internally it is a UUIDv7, which is what the
// database stores: time-ordered, index-friendly, and unchanged by the text form.
//
// Identifiers are opaque. Nothing in the system derives one from personal data,
// and no identifier is reused across aggregate types
// (docs/phase-1/01-overview-scope-principles.md §6.2).
package ids

import (
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

// Kind describes one aggregate's identifier type. Implementations are empty
// structs, so the type parameter costs nothing at runtime while still making
// ID[sessionKind] and ID[checkKind] distinct types to the compiler.
type Kind interface {
	// Prefix is the short external tag, without the separating underscore.
	Prefix() string
	// Name is the aggregate name, used in error messages.
	Name() string
}

var (
	// ErrWrongKind reports an identifier whose prefix belongs to another aggregate.
	ErrWrongKind = errors.New("ids: identifier belongs to a different aggregate")
	// ErrMalformed reports an identifier that is not a well-formed uKYC id.
	ErrMalformed = errors.New("ids: malformed identifier")
)

// ID is an identifier for the aggregate described by K.
type ID[K Kind] struct {
	u uuid.UUID
}

// New returns a fresh time-ordered identifier.
func New[K Kind]() (ID[K], error) {
	u, err := uuid.NewV7()
	if err != nil {
		var k K
		return ID[K]{}, fmt.Errorf("ids: generate %s id: %w", k.Name(), err)
	}
	return ID[K]{u: u}, nil
}

// MustNew is New for cases where a failure to read the system entropy source is
// not a recoverable condition, such as test fixtures and process start-up.
func MustNew[K Kind]() ID[K] {
	id, err := New[K]()
	if err != nil {
		panic(err)
	}
	return id
}

// Parse reads the external text form and checks that the prefix matches K.
func Parse[K Kind](s string) (ID[K], error) {
	var k K
	want := k.Prefix()

	prefix, encoded, found := strings.Cut(s, "_")
	if !found {
		return ID[K]{}, fmt.Errorf("%w: %s id has no prefix", ErrMalformed, k.Name())
	}
	if prefix != want {
		// The prefix is reported because it is not sensitive and makes a
		// mis-wired call site obvious; the body is not.
		return ID[K]{}, fmt.Errorf("%w: got %q, want %q for %s", ErrWrongKind, prefix, want, k.Name())
	}
	b, err := decode(encoded)
	if err != nil {
		return ID[K]{}, fmt.Errorf("%w: %s id body is not valid base32", ErrMalformed, k.Name())
	}
	return ID[K]{u: uuid.UUID(b)}, nil
}

// FromUUID adapts a database value into a typed identifier.
func FromUUID[K Kind](u uuid.UUID) ID[K] { return ID[K]{u: u} }

// UUID returns the underlying value for database round-trips.
func (id ID[K]) UUID() uuid.UUID { return id.u }

// IsZero reports whether the identifier is unset.
func (id ID[K]) IsZero() bool { return id.u == uuid.Nil }

// String renders the external text form.
func (id ID[K]) String() string {
	var k K
	return k.Prefix() + "_" + encode(id.u)
}

// MarshalText implements encoding.TextMarshaler, which covers JSON.
func (id ID[K]) MarshalText() ([]byte, error) {
	if id.IsZero() {
		return nil, fmt.Errorf("ids: refusing to marshal a zero identifier")
	}
	return []byte(id.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (id *ID[K]) UnmarshalText(b []byte) error {
	parsed, err := Parse[K](string(b))
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}

// Value implements driver.Valuer so identifiers can be written directly.
func (id ID[K]) Value() (driver.Value, error) {
	if id.IsZero() {
		return nil, nil
	}
	return id.u.String(), nil
}

// Scan implements sql.Scanner for reads.
func (id *ID[K]) Scan(src any) error {
	if src == nil {
		*id = ID[K]{}
		return nil
	}
	var (
		u   uuid.UUID
		err error
	)
	switch v := src.(type) {
	case string:
		u, err = uuid.Parse(v)
	case []byte:
		u, err = uuid.ParseBytes(v)
	case [16]byte:
		u = uuid.UUID(v)
	default:
		return fmt.Errorf("ids: cannot scan %T into an identifier", src)
	}
	if err != nil {
		return fmt.Errorf("ids: scan identifier: %w", err)
	}
	*id = ID[K]{u: u}
	return nil
}
