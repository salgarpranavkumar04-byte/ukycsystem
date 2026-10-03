// Package tracing answers "why was it slow" and "where did this request go"
// without giving the platform a second place to leak personal data.
//
// # The risk this package exists to remove
//
// A span attribute is a log line by another name. Logs are policed: a PII lint
// reads every structured-logging key in the sensitive packages, and an
// end-to-end scan reads what the gateway actually wrote. Instrumentation that
// accepted arbitrary attributes would route around both — the same fields, out
// to a third-party trace backend, with nothing reading them.
//
// So this package does not accept arbitrary attributes. A span carries only the
// values below, each one an identifier or an enum the system already treats as
// safe to log. There is no Attr(key, value) and no map argument, because the
// way to be sure a name never reaches a trace is to make the name
// unrepresentable rather than to scan for it afterwards.
//
// # Why no third-party HTTP instrumentation
//
// otelhttp and its kin attach their own attributes, including URL queries, and
// vetting what each version of each library decides to record is a standing
// commitment nobody will keep. The middleware here records the same closed
// vocabulary and propagates W3C traceparent, which is what "one trace id across
// the gateway, an agent and the registry" actually needs.
package tracing

import (
	"context"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// Keys. Every attribute a uKYC span may carry is named here, once.
const (
	keyTenant      = "ukyc.tenant_id"
	keyInstitution = "ukyc.institution_id"
	keySession     = "ukyc.session_id"
	keyTransfer    = "ukyc.transfer_session_id"
	keyCredential  = "ukyc.credential_id"
	keyEvidence    = "ukyc.evidence_type"
	keyState       = "ukyc.state"
	keyTrigger     = "ukyc.trigger"
	keyOutcome     = "ukyc.outcome"
	keyRoute       = "ukyc.route"
	keyStatus      = "ukyc.http_status"
	keyRefusal     = "ukyc.refusal_reason"
)

// Allowed reports whether a key may appear on a span. The exporter refuses
// anything else, so a library that attaches its own attributes cannot widen
// what leaves the process.
func Allowed(key string) bool {
	switch key {
	case keyTenant, keyInstitution, keySession, keyTransfer, keyCredential,
		keyEvidence, keyState, keyTrigger, keyOutcome, keyRoute, keyStatus, keyRefusal:
		return true
	}
	return false
}

// Keys lists the vocabulary, for tests and for documentation.
func Keys() []string {
	return []string{keyTenant, keyInstitution, keySession, keyTransfer, keyCredential,
		keyEvidence, keyState, keyTrigger, keyOutcome, keyRoute, keyStatus, keyRefusal}
}

// The vocabulary. Identifiers are uuids and the rest are enums the system
// already writes to logs and audit records, so no value here can be a person.

func TenantID(id uuid.UUID) attribute.KeyValue { return attribute.String(keyTenant, id.String()) }
func InstitutionID(id uuid.UUID) attribute.KeyValue {
	return attribute.String(keyInstitution, id.String())
}
func SessionID(id uuid.UUID) attribute.KeyValue  { return attribute.String(keySession, id.String()) }
func TransferID(id uuid.UUID) attribute.KeyValue { return attribute.String(keyTransfer, id.String()) }
func CredentialID(id uuid.UUID) attribute.KeyValue {
	return attribute.String(keyCredential, id.String())
}

// EvidenceType, State, Trigger and Outcome are enums, not free text: a caller
// that could pass any string here would have found the gap this package closes.
func EvidenceType(t string) attribute.KeyValue { return attribute.String(keyEvidence, t) }
func State(s string) attribute.KeyValue        { return attribute.String(keyState, s) }
func Trigger(t string) attribute.KeyValue      { return attribute.String(keyTrigger, t) }
func Outcome(o string) attribute.KeyValue      { return attribute.String(keyOutcome, o) }

// Route is the registered pattern — "POST /api/v1/verification-sessions/{id}" —
// and never the request's own path, which carries identifiers chosen by whoever
// sent it.
func Route(pattern string) attribute.KeyValue { return attribute.String(keyRoute, pattern) }

// Status is the HTTP status. Refusal is a refusal code, which is already
// designed to be safe to return and to log.
func Status(code int) attribute.KeyValue       { return attribute.Int(keyStatus, code) }
func Refusal(reason string) attribute.KeyValue { return attribute.String(keyRefusal, reason) }

// Start begins a span. It takes the vocabulary and nothing else.
func Start(ctx context.Context, name string, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	return tracer().Start(ctx, name, trace.WithAttributes(attrs...))
}
