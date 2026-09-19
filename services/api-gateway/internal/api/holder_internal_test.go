package api

import (
	"errors"
	"testing"

	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/httpapi"
)

// A throttled presentation is RATE_LIMITED (429), not an internal error; any
// other error passes through for the kernel's mapping.
func TestAThrottledSelectionIsRateLimited(t *testing.T) {
	var e *httpapi.Error
	if err := holderError(transfer.ErrThrottled); !errors.As(err, &e) || e.Code != httpapi.CodeRateLimited {
		t.Fatalf("the throttle maps to %v", err)
	}
	if err := holderError(transfer.ErrCodeNotFound); err != transfer.ErrCodeNotFound {
		t.Fatalf("another error was rewritten: %v", err)
	}
}
