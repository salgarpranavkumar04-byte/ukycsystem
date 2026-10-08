package api_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"ukyc/services/api-gateway/internal/api"
	"ukyc/services/api-gateway/internal/authz"
)

// Every operation in the contract has a protection rule, and every rule names
// an operation that exists. A route added to the spec without a rule would be
// refused at runtime; this makes it fail here first.
func TestEveryContractRouteIsClassified(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "packages", "shared-schemas", "openapi", "ukyc.yaml"))
	if err != nil {
		t.Fatalf("read spec: %v", err)
	}
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse spec: %v", err)
	}
	inSpec := map[string]bool{}
	for path, item := range doc.Paths {
		for method := range item {
			switch method {
			case "get", "post", "put", "patch", "delete":
				inSpec[strings.ToUpper(method)+" "+path] = true
			}
		}
	}

	var missing, stale []string
	for op := range inSpec {
		if _, ok := api.Routes[op]; !ok {
			missing = append(missing, op)
		}
	}
	for op, spec := range api.Routes {
		if op == "/" || op == "" || op == api.HolderPageRoute {
			// The catch-all and the development holder page are not contract
			// operations; they are classified so nothing is served unruled.
			continue
		}
		if !inSpec[op] {
			stale = append(stale, op)
		}
		switch {
		case spec.IsHolder():
			// The holder channel is authenticated by the holder session: a
			// tenant action there would mean a tenant key could open it.
			if spec.Action != "" || spec.Object || spec.Platform || !strings.HasPrefix(op[strings.Index(op, " ")+1:], "/api/v1/holder/") {
				t.Errorf("%s is a holder route with tenant protection, or outside the holder channel", op)
			}
		case !spec.Public && !slicesContains(authz.Actions(), spec.Action):
			t.Errorf("%s names action %q, which the authorization table does not define", op, spec.Action)
		}
		if strings.HasPrefix(op, "POST ") && !spec.Idempotent {
			t.Errorf("%s mutates and is not idempotent (§34.1)", op)
		}
		if strings.Contains(op, "{") && !spec.Object && !spec.Platform {
			t.Errorf("%s names a resource but is marked neither as a tenant object route (BOLA suite) nor as a platform route", op)
		}
		if spec.Object && spec.Platform {
			t.Errorf("%s is marked both as a tenant object and as a platform record", op)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	if len(missing) > 0 || len(stale) > 0 {
		t.Fatalf("unclassified routes %v; rules for routes not in the contract %v", missing, stale)
	}
}

func slicesContains(actions []authz.Action, a authz.Action) bool {
	for _, x := range actions {
		if x == a {
			return true
		}
	}
	return false
}
