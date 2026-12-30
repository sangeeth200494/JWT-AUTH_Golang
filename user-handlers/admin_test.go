package userhandlers

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/sangeeth200494/JWT-AUTH_Golang/middleware"
	"github.com/sangeeth200494/JWT-AUTH_Golang/models"
)

func withAuthContext(r *http.Request, userID uint64, role string) *http.Request {
	ctx := context.WithValue(r.Context(), middleware.UserIDKey, userID)
	ctx = context.WithValue(ctx, middleware.RoleKey, role)
	ctx = context.WithValue(ctx, middleware.StatusKey, models.StatusActive)
	return r.WithContext(ctx)
}

func TestRegisterUser_RejectsRoleMassAssignment(t *testing.T) {
	body := `{"username":"evil","email":"evil@example.com","password":"Password1","role":"super_admin"}`
	req := httptest.NewRequest(http.MethodPost, "/users", bytes.NewBufferString(body))
	rr := httptest.NewRecorder()

	RegisterUser(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when caller sends role field, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestAdminHandlers_RejectNonSuperAdmin(t *testing.T) {
	cases := []struct {
		name    string
		method  string
		target  string
		body    string
		handler http.HandlerFunc
		useMux  bool
	}{
		{"ListUsers", http.MethodGet, "/admin/users", "", ListUsers, false},
		{"CreateUserByAdmin", http.MethodPost, "/admin/users", `{"username":"u","email":"u@example.com","password":"Password1","role":"manager"}`, CreateUserByAdmin, false},
		{"UpdateUser", http.MethodPut, "/admin/users/2", `{"full_name":"New"}`, UpdateUser, true},
		{"UpdateUserStatus", http.MethodPatch, "/admin/users/2/status", `{"status":"deactive"}`, UpdateUserStatus, true},
		{"UpdateUserRole", http.MethodPatch, "/admin/users/2/role", `{"role":"manager"}`, UpdateUserRole, true},
		{"DeleteUser", http.MethodDelete, "/admin/users/2", "", DeleteUser, true},
		{"RetrieveOtherUser", http.MethodGet, "/users/2", "", RetrieveUserByID, true},
	}

	for _, role := range []string{models.RoleUser, models.RoleManager, "admin", ""} {
		for _, tc := range cases {
			t.Run(tc.name+"_"+role, func(t *testing.T) {
				req := httptest.NewRequest(tc.method, tc.target, bytes.NewBufferString(tc.body))
				req = withAuthContext(req, 1, role)
				if tc.useMux {
					req = mux.SetURLVars(req, map[string]string{"id": "2"})
				}
				rr := httptest.NewRecorder()

				tc.handler(rr, req)

				if rr.Code != http.StatusForbidden {
					t.Fatalf("role %q on %s: expected 403, got %d: %s", role, tc.name, rr.Code, rr.Body.String())
				}
			})
		}
	}
}

func TestCreateUserByAdmin_ValidatesRoleAndStatus(t *testing.T) {
	invalidRole := `{"username":"u1","email":"u1@example.com","password":"Password1","role":"admin"}`
	req := withAuthContext(httptest.NewRequest(http.MethodPost, "/admin/users", bytes.NewBufferString(invalidRole)), 1, models.RoleSuperAdmin)
	rr := httptest.NewRecorder()
	CreateUserByAdmin(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid role, got %d: %s", rr.Code, rr.Body.String())
	}

	invalidStatus := `{"username":"u1","email":"u1@example.com","password":"Password1","role":"manager","status":"disabled"}`
	req2 := withAuthContext(httptest.NewRequest(http.MethodPost, "/admin/users", bytes.NewBufferString(invalidStatus)), 1, models.RoleSuperAdmin)
	rr2 := httptest.NewRecorder()
	CreateUserByAdmin(rr2, req2)
	if rr2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid status, got %d: %s", rr2.Code, rr2.Body.String())
	}
}

func TestDeleteUser_RejectsSelfDelete(t *testing.T) {
	req := withAuthContext(httptest.NewRequest(http.MethodDelete, "/admin/users/7", nil), 7, models.RoleSuperAdmin)
	req = mux.SetURLVars(req, map[string]string{"id": "7"})
	rr := httptest.NewRecorder()

	DeleteUser(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for self delete, got %d: %s", rr.Code, rr.Body.String())
	}
}
