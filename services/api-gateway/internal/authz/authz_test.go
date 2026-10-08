package authz_test

import (
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/authz"
)

func principal(roles ...auth.Role) auth.Principal {
	instID := uuid.Must(uuid.NewV7())
	return auth.Principal{
		ID:            uuid.Must(uuid.NewV7()),
		TenantID:      uuid.Must(uuid.NewV7()),
		InstitutionID: &instID,
		Roles:         roles,
	}
}

// TestEveryActionAndRoleCombinationIsDecided walks the whole matrix. It is the
// exhaustive test §24.2 asks for: every action against every role, with the
// expected answer read from the rule table's own declaration, so a rule that is
// added without thought still has to be stated twice.
func TestEveryActionAndRoleCombinationIsDecided(t *testing.T) {
	for _, action := range authz.Actions() {
		permitted := map[auth.Role]bool{}
		for _, r := range authz.RolesFor(action) {
			permitted[r] = true
		}
		if len(permitted) == 0 {
			t.Errorf("action %s has a rule but no role can satisfy it", action)
		}

		for _, role := range auth.Roles() {
			// Capabilities are the institution's, tested on their own below;
			// here the institution has both.
			p := principal(role)
			p.CanIssue, p.CanRely = true, true
			decision := authz.Decide(p, action)
			if decision.Allowed != permitted[role] {
				t.Errorf("%s with role %s: allowed=%v, want %v (%s)",
					action, role, decision.Allowed, permitted[role], authz.Doc(action))
			}
			if !decision.Allowed && decision.Reason == authz.ReasonAllowed {
				t.Errorf("%s with role %s was denied but reported ALLOWED", action, role)
			}
		}
	}
}

func TestAnActionWithNoRuleIsDenied(t *testing.T) {
	// The property the whole package rests on: adding a handler without adding
	// its rule must fail closed, not open.
	decision := authz.Decide(principal(auth.Roles()...), authz.Action("no.such.action"))
	if decision.Allowed {
		t.Fatal("an action with no rule was allowed")
	}
	if decision.Reason != authz.ReasonUnknownAction {
		t.Fatalf("reason is %s, want UNKNOWN_ACTION", decision.Reason)
	}
}

func TestAPrincipalWithNoRolesCanDoNothing(t *testing.T) {
	bare := principal()
	for _, action := range authz.Actions() {
		if authz.Decide(bare, action).Allowed {
			t.Errorf("a principal with no roles was allowed %s", action)
		}
	}
}

func TestHoldingEveryRoleStillDoesNotGrantAnUnknownAction(t *testing.T) {
	all := principal(auth.Roles()...)
	for _, action := range []authz.Action{"", "block.purge", "institution.delete", "audit.rewrite"} {
		if authz.Decide(all, action).Allowed {
			t.Errorf("a principal holding every role was allowed the unknown action %q", action)
		}
	}
}

func TestGovernanceActionsAreNotReachableByOrdinaryRoles(t *testing.T) {
	// Registering, approving and revoking institutions is trust governance.
	// An onboarding or relier key must never reach it.
	governanceOnly := []authz.Action{
		authz.ActionInstitutionRegister,
		authz.ActionInstitutionApprove,
		authz.ActionInstitutionRevoke,
	}
	ordinary := []auth.Role{auth.RoleOnboarding, auth.RoleReviewer, auth.RoleRelier, auth.RoleAuditReader}

	for _, action := range governanceOnly {
		for _, role := range ordinary {
			if authz.Decide(principal(role), action).Allowed {
				t.Errorf("role %s was allowed %s", role, action)
			}
		}
		if !authz.Decide(principal(auth.RoleGovernance), action).Allowed {
			t.Errorf("governance was denied %s", action)
		}
	}
}

func TestSuspendIsReachableByGovernanceAndTheInstitutionItself(t *testing.T) {
	// §30.1: governance, or the institution itself with an admin co-signature.
	// The co-signature is a domain guard, not an authorization rule; this only
	// asserts both principals may attempt it.
	for _, role := range []auth.Role{auth.RoleGovernance, auth.RoleIssuerAdmin} {
		if !authz.Decide(principal(role), authz.ActionInstitutionSuspend).Allowed {
			t.Errorf("role %s was denied institution.suspend", role)
		}
	}
	if authz.Decide(principal(auth.RoleOnboarding), authz.ActionInstitutionSuspend).Allowed {
		t.Error("an onboarding key was allowed to suspend an institution")
	}
}

func TestAuditExportRequiresTheAuditReaderRole(t *testing.T) {
	for _, role := range []auth.Role{auth.RoleOnboarding, auth.RoleReviewer, auth.RoleIssuerAdmin, auth.RoleRelier} {
		if authz.Decide(principal(role), authz.ActionAuditExport).Allowed {
			t.Errorf("role %s was allowed to export the audit trail", role)
		}
	}
	if !authz.Decide(principal(auth.RoleAuditReader), authz.ActionAuditExport).Allowed {
		t.Error("audit_reader was denied audit.export")
	}
}

func TestDeniedDecisionsNameTheRuleAndNotTheData(t *testing.T) {
	// The reason reaches the caller in details.reason_code, so it must name a
	// rule and never carry an identifier or a value.
	decision := authz.Decide(principal(auth.RoleRelier), authz.ActionReviewResolve)
	if decision.Allowed {
		t.Fatal("a relier was allowed to resolve a manual review")
	}

	known := map[authz.Reason]bool{
		authz.ReasonUnknownAction:    true,
		authz.ReasonRoleMissing:      true,
		authz.ReasonCapabilityDenied: true,
		authz.ReasonNoInstitution:    true,
	}
	if !known[decision.Reason] {
		t.Fatalf("reason %q is not one of the declared reason codes", decision.Reason)
	}
}

// §24.3: issuing, reading and changing credentials needs the issuer_admin
// role and an institution that may issue. The role alone is not enough.
func TestCredentialActionsNeedTheIssueCapability(t *testing.T) {
	for _, action := range []authz.Action{authz.ActionCredentialIssue, authz.ActionCredentialRead, authz.ActionCredentialStatus} {
		p := principal(auth.RoleIssuerAdmin)
		if d := authz.Decide(p, action); d.Allowed || d.Reason != authz.ReasonCapabilityDenied {
			t.Errorf("%s without can_issue: %+v", action, d)
		}
		p.CanIssue = true
		if d := authz.Decide(p, action); !d.Allowed {
			t.Errorf("%s with can_issue: %+v", action, d)
		}
		p.InstitutionID = nil
		if d := authz.Decide(p, action); d.Allowed || d.Reason != authz.ReasonNoInstitution {
			t.Errorf("%s with no institution: %+v", action, d)
		}
	}
}

// A share code is the issuer's to give, for its own credential; asking for a
// transfer needs the relier role and can_rely, while reading or cancelling
// one's own transfer needs only the role.
func TestTransferActionsNeedTheirRoleAndCapability(t *testing.T) {
	share := principal(auth.RoleIssuerAdmin)
	if d := authz.Decide(share, authz.ActionShareCodeIssue); d.Allowed || d.Reason != authz.ReasonCapabilityDenied {
		t.Errorf("a share code without can_issue: %+v", d)
	}
	share.CanIssue = true
	if d := authz.Decide(share, authz.ActionShareCodeIssue); !d.Allowed {
		t.Errorf("a share code with can_issue: %+v", d)
	}
	relier := principal(auth.RoleRelier)
	if d := authz.Decide(relier, authz.ActionTransferCreate); d.Allowed || d.Reason != authz.ReasonCapabilityDenied {
		t.Errorf("a transfer without can_rely: %+v", d)
	}
	for _, a := range []authz.Action{authz.ActionTransferRead, authz.ActionTransferCancel} {
		if d := authz.Decide(relier, a); !d.Allowed {
			t.Errorf("%s without can_rely: %+v", a, d)
		}
	}
	relier.CanRely = true
	if d := authz.Decide(relier, authz.ActionTransferCreate); !d.Allowed {
		t.Errorf("a transfer with can_rely: %+v", d)
	}
	for _, a := range []authz.Action{authz.ActionTransferCreate, authz.ActionTransferRead, authz.ActionTransferCancel} {
		issuer := principal(auth.RoleIssuerAdmin, auth.RoleOnboarding)
		issuer.CanIssue, issuer.CanRely = true, true
		if d := authz.Decide(issuer, a); d.Allowed {
			t.Errorf("%s by a non-relier role: %+v", a, d)
		}
	}
}

func TestLaterPhase1BActionsAreAbsentRatherThanDeclaredAndDenied(t *testing.T) {
	// Reliance comes with Sprint 1.7. Declaring it now and denying it would
	// make it look as though the rule had been considered; leaving it out
	// makes any use fail as unknown.
	for _, action := range []authz.Action{
		"link.create",
	} {
		d := authz.Decide(principal(auth.Roles()...), action)
		if d.Reason != authz.ReasonUnknownAction {
			t.Errorf("action %s is declared; Phase 1B actions should not exist yet", action)
		}
	}
}
