package fsm

import (
	"errors"
	"fmt"
)

// Code is the stable, machine-readable classification of a kernel failure.
//
// These are the codes the API contract publishes
// (docs/phase-1/12-api-contract.md §34.5). They are defined here rather than in
// the HTTP layer because the distinction between "this can never work" and
// "this could work if you retry" is a property of the domain rule that failed,
// not of the transport carrying the answer.
type Code string

const (
	// CodeIllegalTransition means the state machine has no such transition.
	// Retrying is pointless.
	CodeIllegalTransition Code = "ILLEGAL_TRANSITION"

	// CodePreconditionFailed means the transition exists but its guard rejected
	// the attempt, for example consent that is not yet granted. Reason carries
	// which guard failed.
	CodePreconditionFailed Code = "PRECONDITION_FAILED"

	// CodeForbidden means this kind of actor may never trigger this transition.
	CodeForbidden Code = "FORBIDDEN"

	// CodeConflict means another writer changed the aggregate first. The caller
	// should re-read and decide again; this is the one retryable code.
	CodeConflict Code = "CONFLICT"

	// CodeNotFound means the aggregate does not exist, or belongs to another
	// tenant. The two are deliberately indistinguishable to callers.
	CodeNotFound Code = "NOT_FOUND"
)

// Retryable reports whether an identical retry could later succeed.
func (c Code) Retryable() bool { return c == CodeConflict }

// Error is a structured kernel failure.
//
// Illegal transitions are rejected with one of these rather than being ignored:
// a silent no-op would leave the caller believing a state change happened.
type Error struct {
	Code Code
	// Reason is a stable sub-code, e.g. TERMINAL_STATE or CONSENT_NOT_GRANTED.
	// It is safe to expose: it names a rule, never data.
	Reason  string
	Message string
	Err     error
}

func (e *Error) Error() string {
	if e.Reason == "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return fmt.Sprintf("%s (%s): %s", e.Code, e.Reason, e.Message)
}

func (e *Error) Unwrap() error { return e.Err }

// Retryable reports whether the caller may retry unchanged.
func (e *Error) Retryable() bool { return e.Code.Retryable() }

// PreconditionFailed builds a guard rejection. Guards use this so every
// precondition failure names the rule that refused.
func PreconditionFailed(reason, format string, args ...any) *Error {
	return &Error{
		Code:    CodePreconditionFailed,
		Reason:  reason,
		Message: fmt.Sprintf(format, args...),
	}
}

// Conflict builds the optimistic-concurrency failure.
func Conflict(format string, args ...any) *Error {
	return &Error{
		Code:    CodeConflict,
		Reason:  "VERSION_MISMATCH",
		Message: fmt.Sprintf(format, args...),
	}
}

// ConflictBecause is a conflict that has its own reason, for the refusals a
// client is expected to act on differently: "another change is already open"
// is not a version mismatch, and a client that machine-reads the reason should
// not have to parse the message to tell them apart.
func ConflictBecause(reason, format string, args ...any) *Error {
	return &Error{
		Code:    CodeConflict,
		Reason:  reason,
		Message: fmt.Sprintf(format, args...),
	}
}

// NotFound builds the aggregate-missing failure.
func NotFound(format string, args ...any) *Error {
	return &Error{
		Code:    CodeNotFound,
		Reason:  "NOT_FOUND",
		Message: fmt.Sprintf(format, args...),
	}
}

// CodeOf extracts the kernel code from an error, reporting false for errors
// that did not originate here.
func CodeOf(err error) (Code, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e.Code, true
	}
	return "", false
}

// IsCode reports whether err carries the given code.
func IsCode(err error, code Code) bool {
	got, ok := CodeOf(err)
	return ok && got == code
}
