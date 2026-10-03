package tracing

import (
	"context"
	"fmt"
	"os"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.27.0"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// scope names this codebase's spans.
const scope = "ukyc/services/api-gateway"

// tracer is the global tracer, or a no-op where tracing was never installed —
// which is most tests, and any deployment that has not configured an exporter.
// Tracing that is not set up must cost nothing and change nothing.
func tracer() trace.Tracer {
	if provider == nil {
		return noop.NewTracerProvider().Tracer(scope)
	}
	return provider.Tracer(scope)
}

var provider *sdktrace.TracerProvider

// Install sends spans to exp and returns the function that flushes them.
//
// The exporter is wrapped before it is used, so everything that reaches it has
// been through the vocabulary check — including spans this codebase did not
// create. An instrumentation library added later cannot widen what leaves the
// process by attaching attributes of its own.
func Install(exp sdktrace.SpanExporter, serviceName string) func(context.Context) error {
	provider = sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(onlyTheVocabulary{next: exp}),
		sdktrace.WithResource(resourceFor(serviceName)),
	)
	otel.SetTracerProvider(provider)
	// W3C traceparent, so a signing request keeps one trace id across the
	// gateway, an agent and the registry.
	otel.SetTextMapPropagator(propagation.TraceContext{})
	return func(ctx context.Context) error {
		if provider == nil {
			return nil
		}
		err := provider.Shutdown(ctx)
		provider = nil
		return err
	}
}

// onlyTheVocabulary drops every attribute this codebase has not declared.
//
// Default-deny rather than a denylist: a list of forbidden names has to be kept
// up with every field anyone adds, and the one that is missed is the one that
// leaks. A span that carries nothing but declared keys cannot carry a person's
// name under any spelling of it.
type onlyTheVocabulary struct{ next sdktrace.SpanExporter }

func (o onlyTheVocabulary) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	out := make([]sdktrace.ReadOnlySpan, 0, len(spans))
	for _, s := range spans {
		out = append(out, vocabularyOnly{ReadOnlySpan: s, attrs: keep(s.Attributes())})
	}
	return o.next.ExportSpans(ctx, out)
}

func (o onlyTheVocabulary) Shutdown(ctx context.Context) error { return o.next.Shutdown(ctx) }

func keep(in []attribute.KeyValue) []attribute.KeyValue {
	out := make([]attribute.KeyValue, 0, len(in))
	for _, kv := range in {
		if Allowed(string(kv.Key)) {
			out = append(out, kv)
		}
	}
	return out
}

// vocabularyOnly is a span with its attributes narrowed. Embedding the
// interface keeps every other reading — name, timings, status, trace id —
// exactly as the SDK recorded it.
type vocabularyOnly struct {
	sdktrace.ReadOnlySpan
	attrs []attribute.KeyValue
}

func (v vocabularyOnly) Attributes() []attribute.KeyValue { return v.attrs }

// resourceFor names the process a span came from. Nothing else: a resource is
// attached to every span, so anything put here is attached to everything.
func resourceFor(serviceName string) *resource.Resource {
	return resource.NewWithAttributes(semconv.SchemaURL, semconv.ServiceName(serviceName))
}

// ForceFlush sends what has been recorded, for a test that wants to read it and
// for a process that is shutting down.
func ForceFlush(ctx context.Context) error {
	if provider == nil {
		return nil
	}
	return provider.ForceFlush(ctx)
}

// FromEnv installs an exporter when OTEL_EXPORTER_OTLP_ENDPOINT names one, and
// does nothing when it does not.
//
// The variable is read here rather than left to the exporter's own defaults on
// purpose. otlptracehttp with no endpoint falls back to localhost:4318, so a
// deployment that never asked for tracing would spend every batch interval
// trying to reach a collector that is not there — and in a dev compose, would
// quietly start sending traces to whatever else happened to be on that port.
// Tracing is opt-in, and the way to opt in is to say where.
func FromEnv(ctx context.Context, serviceName string) (func(context.Context) error, error) {
	endpoint := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	if endpoint == "" {
		return func(context.Context) error { return nil }, nil
	}
	exp, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(endpoint))
	if err != nil {
		return nil, fmt.Errorf("tracing: reach the collector at %s: %w", endpoint, err)
	}
	return Install(exp, serviceName), nil
}
