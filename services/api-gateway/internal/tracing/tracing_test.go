package tracing_test

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	oteltrace "go.opentelemetry.io/otel/trace"

	"ukyc/services/api-gateway/internal/tracing"
)

func installed(t *testing.T) *tracetest.InMemoryExporter {
	t.Helper()
	exp := tracetest.NewInMemoryExporter()
	shutdown := tracing.Install(exp, "api-gateway-test")
	t.Cleanup(func() { _ = shutdown(context.Background()) })
	return exp
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v", err)
	}
}

// A span carries what the vocabulary gives it.
func TestASpanCarriesTheVocabulary(t *testing.T) {
	exp := installed(t)
	tenant, session := uuid.New(), uuid.New()

	_, span := tracing.Start(context.Background(), "advance",
		tracing.TenantID(tenant), tracing.SessionID(session),
		tracing.State("SCORING"), tracing.Trigger("record_decision"))
	span.End()
	must(t, flush(t))

	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("%d spans exported", len(spans))
	}
	got := map[string]string{}
	for _, kv := range spans[0].Attributes {
		got[string(kv.Key)] = kv.Value.String()
	}
	if got["ukyc.tenant_id"] != tenant.String() || got["ukyc.session_id"] != session.String() {
		t.Fatalf("the span did not carry its identifiers: %v", got)
	}
	if got["ukyc.state"] != "SCORING" {
		t.Fatalf("the span did not carry its state: %v", got)
	}
}

// The one that matters: an attribute this codebase never declared does not
// leave the process, however it got onto the span. A library added later, or a
// well-meaning caller reaching past the vocabulary, cannot widen what is
// exported.
func TestAnUndeclaredAttributeNeverLeaves(t *testing.T) {
	exp := installed(t)

	_, span := tracing.Start(context.Background(), "advance", tracing.TenantID(uuid.New()))
	// Exactly what instrumentation does, and exactly what must not survive.
	span.SetAttributes(
		attribute.String("applicant_full_name", "A. Holder"),
		attribute.String("url.query", "?email=a@example.com"),
		attribute.String("http.request.header.authorization", "Bearer secret"),
		attribute.String("db.statement", "SELECT legal_name FROM identity_blocks"),
	)
	span.End()
	must(t, flush(t))

	for _, kv := range exp.GetSpans()[0].Attributes {
		if !tracing.Allowed(string(kv.Key)) {
			t.Errorf("an undeclared attribute left the process: %s = %s", kv.Key, kv.Value.String())
		}
	}
	if n := len(exp.GetSpans()[0].Attributes); n != 1 {
		t.Fatalf("%d attributes survived; only the declared one should have", n)
	}
}

// The captured-log scan, applied to spans. Keys are closed by construction, so
// what is left to check is that no *value* can be a person: every one is a
// uuid, a number, an enum, or a route pattern.
var (
	isUUID  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	isEnum  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)
	isRoute = regexp.MustCompile(`^[A-Z]+ /[A-Za-z0-9/_{}.:-]*$`)
)

func TestNoSpanValueCanBeAPerson(t *testing.T) {
	exp := installed(t)
	_, span := tracing.Start(context.Background(), "advance",
		tracing.TenantID(uuid.New()), tracing.InstitutionID(uuid.New()),
		tracing.SessionID(uuid.New()), tracing.TransferID(uuid.New()),
		tracing.CredentialID(uuid.New()), tracing.EvidenceType("LIVENESS"),
		tracing.State("STEP_UP_REQUIRED"), tracing.Trigger("open_step_up"),
		tracing.Outcome("STEP_UP_REQUIRED"), tracing.Refusal("ATTEMPT_CAP_REACHED"),
		tracing.Route("POST /api/v1/verification-sessions/{session_id}/captures"),
		tracing.Status(202))
	span.End()
	must(t, flush(t))

	attrs := exp.GetSpans()[0].Attributes
	if len(attrs) != len(tracing.Keys()) {
		t.Fatalf("%d attributes exported for %d declared keys", len(attrs), len(tracing.Keys()))
	}
	for _, kv := range attrs {
		v := kv.Value.String()
		if kv.Value.Type() == attribute.INT64 {
			continue
		}
		if !isUUID.MatchString(v) && !isEnum.MatchString(v) && !isRoute.MatchString(v) {
			t.Errorf("%s carries %q, which is neither an identifier, an enum nor a route", kv.Key, v)
		}
		if strings.ContainsAny(v, "@ ") && !isRoute.MatchString(v) {
			t.Errorf("%s carries %q, which looks like free text", kv.Key, v)
		}
	}
}

// One trace id across processes: a request arriving with a traceparent
// continues that trace rather than starting its own, which is what makes a
// signing request followable from the gateway into an agent.
func TestATraceCrossesAProcessBoundary(t *testing.T) {
	exp := installed(t)

	// What the gateway would send.
	ctx, parent := tracing.Start(context.Background(), "gateway")
	carrier := propagation.MapCarrier{}
	otel.GetTextMapPropagator().Inject(ctx, carrier)
	parent.End()

	if carrier["traceparent"] == "" {
		t.Fatal("nothing was propagated; an agent would start its own trace")
	}

	// What the agent would do with it.
	incoming := otel.GetTextMapPropagator().Extract(context.Background(), carrier)
	_, child := tracing.Start(incoming, "agent.sign")
	child.End()
	must(t, flush(t))

	spans := exp.GetSpans()
	if len(spans) != 2 {
		t.Fatalf("%d spans", len(spans))
	}
	if spans[0].SpanContext.TraceID() != spans[1].SpanContext.TraceID() {
		t.Fatalf("the trace did not cross: %s then %s",
			spans[0].SpanContext.TraceID(), spans[1].SpanContext.TraceID())
	}
}

// Tracing that was never installed costs nothing and changes nothing.
func TestWithoutInstallationSpansAreNoOps(t *testing.T) {
	ctx, span := tracing.Start(context.Background(), "advance", tracing.TenantID(uuid.New()))
	defer span.End()
	if span.SpanContext().IsValid() {
		t.Fatal("a span was recorded with no provider installed")
	}
	if oteltrace.SpanFromContext(ctx) == nil {
		t.Fatal("no span in the context")
	}
}

func flush(t *testing.T) error {
	t.Helper()
	return tracing.ForceFlush(context.Background())
}

// Tracing is opt-in. Without an endpoint nothing is installed, so a deployment
// that never asked for it does not spend every batch interval reaching for a
// collector that is not there — which is what the exporter's own default to
// localhost:4318 would have done.
func TestWithoutAnEndpointNothingIsInstalled(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	shutdown, err := tracing.FromEnv(context.Background(), "api-gateway")
	must(t, err)
	defer func() { must(t, shutdown(context.Background())) }()

	_, span := tracing.Start(context.Background(), "advance")
	defer span.End()
	if span.SpanContext().IsValid() {
		t.Fatal("a span was recorded with no endpoint configured")
	}
}

// With one, spans are recorded. Nothing here reaches the network: the exporter
// batches, and the test ends before it sends.
func TestWithAnEndpointSpansAreRecorded(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")
	shutdown, err := tracing.FromEnv(context.Background(), "api-gateway")
	must(t, err)
	defer func() { _ = shutdown(context.Background()) }()

	_, span := tracing.Start(context.Background(), "advance")
	defer span.End()
	if !span.SpanContext().IsValid() {
		t.Fatal("no span was recorded with an endpoint configured")
	}
}
