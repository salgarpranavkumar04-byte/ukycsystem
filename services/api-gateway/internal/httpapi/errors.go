// Package httpapi holds the HTTP surface primitives: the shared error model,
// request identity, authentication and the idempotency middleware.
//
// Nothing here knows about a specific endpoint. These are the rules every
// endpoint obeys (docs/phase-1/12-api-contract.md §34.1).
package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Code is a stable, machine-readable error code from §34.5.
//
// The kernel's own codes are reused verbatim where they mean the same thing, so
// a caller sees one vocabulary rather than a transport translation of another.
type Code string

const (
	CodeValidationFailed       Code = "VALIDATION_FAILED"
	CodeUnauthenticated        Code = "UNAUTHENTICATED"
	CodeForbidden              Code = "FORBIDDEN"
	CodeNotFound               Code = "NOT_FOUND"
	CodeIllegalTransition      Code = "ILLEGAL_TRANSITION"
	CodeConflict               Code = "CONFLICT"
	CodeAlreadyConsumed        Code = "ALREADY_CONSUMED"
	CodePayloadTooLarge        Code = "PAYLOAD_TOO_LARGE"
	CodePreconditionFailed     Code = "PRECONDITION_FAILED"
	CodeIdempotencyKeyReused   Code = "IDEMPOTENCY_KEY_REUSED"
	CodeIdempotencyKeyRequired Code = "IDEMPOTENCY_KEY_REQUIRED"
	CodeRateLimited            Code = "RATE_LIMITED"
	CodeDependencyUnavailable  Code = "DEPENDENCY_UNAVAILABLE"
	CodeInternal               Code = "INTERNAL"
)

// status and retryability per §34.5. Keeping them in one table means the two
// cannot drift: a code is never 409 in one handler and 422 in another.
var codeTable = map[Code]struct {
	status    int
	retryable bool
}{
	CodeValidationFailed:       {http.StatusBadRequest, false},
	CodeUnauthenticated:        {http.StatusUnauthorized, false},
	CodeForbidden:              {http.StatusForbidden, false},
	CodeNotFound:               {http.StatusNotFound, false},
	CodeIllegalTransition:      {http.StatusConflict, false},
	CodeConflict:               {http.StatusConflict, true},
	CodeAlreadyConsumed:        {http.StatusConflict, false},
	CodePayloadTooLarge:        {http.StatusRequestEntityTooLarge, false},
	CodePreconditionFailed:     {http.StatusUnprocessableEntity, false},
	CodeIdempotencyKeyReused:   {http.StatusUnprocessableEntity, false},
	CodeIdempotencyKeyRequired: {http.StatusBadRequest, false},
	CodeRateLimited:            {http.StatusTooManyRequests, true},
	CodeDependencyUnavailable:  {http.StatusServiceUnavailable, true},
	CodeInternal:               {http.StatusInternalServerError, false},
}

// Status returns the HTTP status for a code, and whether the code is known.
func (c Code) Status() (int, bool) {
	e, ok := codeTable[c]
	return e.status, ok
}

// Retryable reports whether an identical retry could later succeed.
func (c Code) Retryable() bool { return codeTable[c].retryable }

// Codes lists every code, sorted. Used by the contract-parity test.
func Codes() []Code {
	out := make([]Code, 0, len(codeTable))
	for c := range codeTable {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Error is a failure ready to be rendered as an ErrorResponse.
type Error struct {
	Code Code
	// Message is developer-facing and safe to return: it names rules and
	// identifiers, never claim values, names or biometrics.
	Message string
	// Details carries reason codes and identifiers only (§34.1). It is rendered
	// verbatim, so nothing that could hold personal data belongs in it.
	Details map[string]string
	// Err is the underlying cause. It is logged, never rendered.
	Err error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Err)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func (e *Error) Unwrap() error { return e.Err }

// Errorf builds an Error.
func Errorf(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// WithDetails attaches reason codes and identifiers.
func (e *Error) WithDetails(details map[string]string) *Error {
	e.Details = details
	return e
}

// WithCause attaches a cause for the log without exposing it to the caller.
func (e *Error) WithCause(err error) *Error {
	e.Err = err
	return e
}

// FromKernel maps a kernel failure onto the HTTP vocabulary.
//
// The mapping is deliberately total: an error the kernel did not produce
// becomes INTERNAL rather than leaking its text, because an unrecognised error
// is exactly the one whose message has not been reviewed for what it says.
func FromKernel(err error) *Error {
	if err == nil {
		return nil
	}

	var httpErr *Error
	if errors.As(err, &httpErr) {
		return httpErr
	}

	var kernelErr *fsm.Error
	if !errors.As(err, &kernelErr) {
		return &Error{
			Code:    CodeInternal,
			Message: "the request could not be completed",
			Err:     err,
		}
	}

	code := CodeInternal
	switch kernelErr.Code {
	case fsm.CodeIllegalTransition:
		code = CodeIllegalTransition
	case fsm.CodePreconditionFailed:
		code = CodePreconditionFailed
	case fsm.CodeForbidden:
		code = CodeForbidden
	case fsm.CodeConflict:
		code = CodeConflict
	case fsm.CodeNotFound:
		code = CodeNotFound
	}

	out := &Error{Code: code, Message: kernelErr.Message, Err: err}
	if kernelErr.Reason != "" {
		// Reason names a rule, never data, which is why it is safe here.
		out.Details = map[string]string{"reason_code": kernelErr.Reason}
	}
	return out
}

// Write renders an error as the shared ErrorResponse and logs the cause.
//
// Every non-2xx response goes through here, so the shape cannot vary by
// handler (story P1.1/S13).
func Write(w http.ResponseWriter, r *http.Request, logger *slog.Logger, err error) {
	e := FromKernel(err)
	status, known := e.Code.Status()
	if !known {
		// A code with no status is a programming error in this package, not a
		// reason to send something unparseable.
		status = http.StatusInternalServerError
		e = &Error{Code: CodeInternal, Message: "the request could not be completed", Err: err}
	}

	requestID := RequestIDFrom(r.Context())
	body := generated.ErrorResponse{
		Code:      string(e.Code),
		Message:   e.Message,
		Retryable: e.Code.Retryable(),
		RequestId: requestID,
	}
	if len(e.Details) > 0 {
		details := e.Details
		body.Details = &details
	}

	if logger != nil {
		level := slog.LevelWarn
		if status >= http.StatusInternalServerError {
			level = slog.LevelError
		}
		logger.Log(r.Context(), level, "request failed",
			"code", e.Code, "status", status, "request_id", requestID,
			"method", r.Method, "route", RouteFrom(r.Context()), "error", e.Error())
	}

	w.Header().Set("Content-Type", "application/json")
	if e.Code == CodeRateLimited {
		w.Header().Set("Retry-After", "1")
	}
	w.WriteHeader(status)
	if encodeErr := json.NewEncoder(w).Encode(body); encodeErr != nil && logger != nil {
		logger.ErrorContext(r.Context(), "could not write error response",
			"request_id", requestID, "error", encodeErr)
	}
}

// NotFound answers every unrouted request in the shared shape. Registered as
// the router's catch-all: without it, an unknown path gets net/http's plain-text
// 404 and a client parsing errors has to handle two formats (story P1.1/S13).
func NotFound(logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Write(w, r, logger, Errorf(CodeNotFound, "no such endpoint"))
	})
}

// MethodNotAllowed answers a path that exists under another method.
func MethodNotAllowed(logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Write(w, r, logger, Errorf(CodeNotFound, "no such endpoint"))
	})
}
