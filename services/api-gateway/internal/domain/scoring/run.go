package scoring

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Registry maps model versions to engines.
//
// Registering a new engine never changes a stored result: results are
// persisted with the model version that produced them and never recomputed.
type Registry struct {
	engines map[string]Engine
}

// NewRegistry builds a registry, refusing two engines claiming one version.
func NewRegistry(engines ...Engine) (*Registry, error) {
	r := &Registry{engines: map[string]Engine{}}
	for _, e := range engines {
		if e == nil {
			return nil, errors.New("scoring: a nil engine")
		}
		if _, dup := r.engines[e.ModelVersion()]; dup {
			return nil, fmt.Errorf("scoring: two engines claim model version %s", e.ModelVersion())
		}
		r.engines[e.ModelVersion()] = e
	}
	return r, nil
}

// DefaultTimeout bounds one scoring call.
const DefaultTimeout = 5 * time.Second

// Run scores an input with the requested engine, turning every way that can go
// wrong into an ERRORED result rather than an error.
//
// An engine that panics, runs past its deadline, returns an error or returns
// something that is not a valid result has failed; the session still needs a
// ScoreResult to record, and policy maps ERRORED to manual review. Returning a
// Go error instead would leave the session with nothing to decide on.
func (r *Registry) Run(ctx context.Context, in Input, timeout time.Duration) Result {
	engine, ok := r.engines[in.RequestedModelVersion]
	if !ok {
		return errored(in, ReasonModelVersionUnavailable)
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type outcome struct {
		res Result
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				done <- outcome{err: fmt.Errorf("scoring: engine panicked: %v", p)}
			}
		}()
		res, err := engine.Score(callCtx, in.Normalise())
		done <- outcome{res: res, err: err}
	}()

	select {
	case <-callCtx.Done():
		return errored(in, ReasonEngineTimeout)
	case o := <-done:
		if o.err != nil {
			return errored(in, ReasonEngineFailed)
		}
		if !wellFormed(o.res, engine) {
			return errored(in, ReasonEngineFailed)
		}
		return o.res
	}
}

// wellFormed rejects an engine result that breaks the output contract, so a
// buggy engine cannot write a score of 5000 or claim another model's version.
func wellFormed(r Result, e Engine) bool {
	if r.ModelVersion != e.ModelVersion() || r.FeatureSchemaVersion != e.FeatureSchemaVersion() {
		return false
	}
	switch r.Status {
	case StatusGenerated:
		return r.Score != nil && *r.Score >= 0 && *r.Score <= 1000
	case StatusErrored:
		return r.Score == nil && len(r.ReasonCodes) > 0
	}
	return false
}

func errored(in Input, reason string) Result {
	return Result{
		Status:               StatusErrored,
		ModelVersion:         in.RequestedModelVersion,
		ScoringConfigVersion: "none",
		FeatureSchemaVersion: in.FeatureSchemaVersion,
		ReasonCodes:          []string{reason},
		EngineBuildDigest:    "none",
	}
}

// NotScored is the result recorded when a hard gate failed. The engine is not
// consulted: there is nothing it could say that would change the outcome.
func NotScored(in Input) Result {
	return Result{
		Status:               StatusNotScored,
		ModelVersion:         in.RequestedModelVersion,
		ScoringConfigVersion: "none",
		FeatureSchemaVersion: in.FeatureSchemaVersion,
		ReasonCodes:          []string{ReasonHardGateFailed},
		EngineBuildDigest:    "none",
	}
}
