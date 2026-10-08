//go:build dev

package standin

import (
	"context"
	"strings"

	"ukyc/services/api-gateway/internal/domain/institutionreuse"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// ReusePresence is the stand-in for the fresh presence check at a relying
// institution (Phase 2B, ADR-030): liveness on the relier's new short video,
// and a 1:1 match against the government document's photo. A capture whose
// reference starts "spoof-" fails liveness; one starting "other-" is a live
// person who is not the person in the document. Every answer is STAND_IN, so
// HG-PROV keeps it out of any deployment but dev. The real engine is P1.12.
type ReusePresence struct{}

// Check implements institutionreuse.Presence.
func (ReusePresence) Check(_ context.Context, in institutionreuse.PresenceInput) (institutionreuse.PresenceResult, error) {
	out := institutionreuse.PresenceResult{Liveness: verification.ResultPass, FaceMatch: verification.ResultPass,
		ProviderClass: verification.ClassStandIn}
	switch {
	case strings.HasPrefix(in.CaptureRef, "spoof-"):
		out.Liveness, out.FaceMatch = verification.ResultFail, verification.ResultUnknown
	case strings.HasPrefix(in.CaptureRef, "other-"):
		out.FaceMatch = verification.ResultFail
	}
	return out, nil
}
