package models

import "testing"

func TestAPIResponseError(t *testing.T) {
	resp := &APIResponse{
		Code:    400,
		Message: "Bad Request",
		Details: "Invalid field",
	}
	expected := "Error400:Bad Request"
	if resp.Error() != expected {
		t.Fatalf("expected error string %q, got %q", expected, resp.Error())
	}
}

func TestNormalizeRole(t *testing.T) {
	valid := map[string]string{
		"user":        RoleUser,
		" USER ":      RoleUser,
		"manager":     RoleManager,
		"Manager":     RoleManager,
		"super_admin": RoleSuperAdmin,
		"super admin": RoleSuperAdmin,
		"Super-Admin": RoleSuperAdmin,
	}
	for input, want := range valid {
		got, ok := NormalizeRole(input)
		if !ok || got != want {
			t.Fatalf("NormalizeRole(%q) = (%q, %v), want (%q, true)", input, got, ok, want)
		}
	}

	for _, invalid := range []string{"", "admin", "owner", "root"} {
		if got, ok := NormalizeRole(invalid); ok {
			t.Fatalf("NormalizeRole(%q) unexpectedly succeeded with %q", invalid, got)
		}
	}
}

func TestNormalizeStatus(t *testing.T) {
	valid := map[string]string{
		"active":     StatusActive,
		" ACTIVE ":   StatusActive,
		"deactive":   StatusDeactive,
		" Deactive ": StatusDeactive,
	}
	for input, want := range valid {
		got, ok := NormalizeStatus(input)
		if !ok || got != want {
			t.Fatalf("NormalizeStatus(%q) = (%q, %v), want (%q, true)", input, got, ok, want)
		}
	}

	for _, invalid := range []string{"", "inactive", "true", "disabled", "suspended"} {
		if got, ok := NormalizeStatus(invalid); ok {
			t.Fatalf("NormalizeStatus(%q) unexpectedly succeeded with %q", invalid, got)
		}
	}
}

func TestIsSuperAdmin(t *testing.T) {
	if !IsSuperAdmin(RoleSuperAdmin) {
		t.Fatal("expected super_admin to return true")
	}
	for _, r := range []string{RoleUser, RoleManager, "admin", ""} {
		if IsSuperAdmin(r) {
			t.Fatalf("expected %q to return false", r)
		}
	}
}
