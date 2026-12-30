package tests

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/sangeeth200494/JWT-AUTH_Golang/metrics"
)

func TestMetricsMiddlewareAndEndpoint(t *testing.T) {
	router := mux.NewRouter()
	router.Use(metrics.Middleware)
	router.Handle("/metrics", metrics.Handler()).Methods("GET")
	router.HandleFunc("/users/{id:[0-9]+}", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}).Methods("GET")

	// Hit a parameterized route to verify route-template normalization (no raw IDs in labels).
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/users/12345", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	scrape := httptest.NewRecorder()
	router.ServeHTTP(scrape, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if scrape.Code != http.StatusOK {
		t.Fatalf("expected /metrics 200, got %d", scrape.Code)
	}
	body := scrape.Body.String()

	for _, want := range []string{
		"http_requests_total",
		"http_request_duration_seconds",
		"http_requests_in_flight",
		"db_pool_max_open_connections",
		`route="/users/{id:[0-9]+}"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected /metrics output to contain %q", want)
		}
	}
	if strings.Contains(body, "/users/12345") {
		t.Fatalf("cardinality leak: /metrics must normalize IDs, not expose /users/12345")
	}
}
