package models

import "testing"

// import (
// 	"testing"
// )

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
