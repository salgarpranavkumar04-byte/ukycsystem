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

// LOG_LEVEL was required and read but never applied: the service logged at
// INFO whatever it was set to (found by the Sprint 1.3 system run).
func TestTheLogLevelIsApplied(t *testing.T) {
	for _, tc := range []struct {
		setting    string
		debugShown bool
		infoShown  bool
	}{
		{"debug", true, true},
		{"INFO", false, true},
		{"warn", false, false},
		{"error", false, false},
	} {
		level, err := ParseLevel(tc.setting)
		if err != nil {
			t.Fatalf("%s: %v", tc.setting, err)
		}
		var buf bytes.Buffer
		logger := NewLoggerAt(&buf, level)
		logger.Debug("debug line")
		logger.Info("info line")
		if got := bytes.Contains(buf.Bytes(), []byte("debug line")); got != tc.debugShown {
			t.Errorf("LOG_LEVEL=%s: debug shown %v, want %v", tc.setting, got, tc.debugShown)
		}
		if got := bytes.Contains(buf.Bytes(), []byte("info line")); got != tc.infoShown {
			t.Errorf("LOG_LEVEL=%s: info shown %v, want %v", tc.setting, got, tc.infoShown)
		}
	}
	if _, err := ParseLevel("verbose"); err == nil {
		t.Fatal("an unknown level was accepted")
	}
}
