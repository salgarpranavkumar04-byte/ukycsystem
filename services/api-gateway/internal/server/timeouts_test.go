package server_test

import (
	"testing"
	"time"

	"ukyc/services/api-gateway/internal/api"
	"ukyc/services/api-gateway/internal/server"
)

// A handler's upstream deadline has to leave time to write the response.
// With the document-source pull and the server's write timeout both at ten
// seconds, a source that never answered produced its 503 just after the
// server had closed the connection: the caller saw a dropped connection, not a
// retryable error. The margin covers authentication, the database work around
// the pull and writing the error.
func TestAnUpstreamDeadlineEndsInsideTheWriteTimeout(t *testing.T) {
	const margin = 3 * time.Second
	if api.SourceFetchTimeout+margin > server.WriteTimeout {
		t.Fatalf("the document-source pull may take %s of a %s write timeout; leave at least %s to answer",
			api.SourceFetchTimeout, server.WriteTimeout, margin)
	}
}
