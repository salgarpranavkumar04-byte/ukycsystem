package logging

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestPIIScrubbing(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLoggerWithWriter(&buf)

	logger.Info("test message", "applicant_dob", "1990-01-01", "safe_field", "value")

	var output map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &output); err != nil {
		t.Fatalf("Failed to parse log output: %v", err)
	}

	if _, exists := output["applicant_dob"]; exists {
		t.Error("Expected 'applicant_dob' to be stripped, but it was present in the log output")
	}

	if val, exists := output["safe_field"]; !exists || val != "value" {
		t.Errorf("Expected 'safe_field' to be 'value', got %v", val)
	}
}
