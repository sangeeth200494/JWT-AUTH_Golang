package metrics

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/sangeeth200494/JWT-AUTH_Golang/database"
)

var (
	httpRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "Total number of HTTP requests processed, partitioned by method, route, and status code.",
		},
		[]string{"method", "route", "status"},
	)

	httpRequestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "http_request_duration_seconds",
			Help:    "HTTP request latency distribution in seconds.",
			Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		},
		[]string{"method", "route", "status"},
	)

	httpRequestsInFlight = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "http_requests_in_flight",
			Help: "Current number of HTTP requests being served concurrently.",
		},
	)
)

type dbPoolCollector struct {
	maxOpen  *prometheus.Desc
	open     *prometheus.Desc
	inUse    *prometheus.Desc
	idle     *prometheus.Desc
	waitCnt  *prometheus.Desc
	waitSecs *prometheus.Desc
}

func newDBPoolCollector() *dbPoolCollector {
	return &dbPoolCollector{
		maxOpen:  prometheus.NewDesc("db_pool_max_open_connections", "Maximum number of open PostgreSQL connections.", nil, nil),
		open:     prometheus.NewDesc("db_pool_open_connections", "Current number of open PostgreSQL connections (in-use + idle).", nil, nil),
		inUse:    prometheus.NewDesc("db_pool_in_use_connections", "Current number of PostgreSQL connections currently in use.", nil, nil),
		idle:     prometheus.NewDesc("db_pool_idle_connections", "Current number of idle PostgreSQL connections.", nil, nil),
		waitCnt:  prometheus.NewDesc("db_pool_wait_count_total", "Total number of connections waited for.", nil, nil),
		waitSecs: prometheus.NewDesc("db_pool_wait_duration_seconds_total", "Total time blocked waiting for a new PostgreSQL connection.", nil, nil),
	}
}

func (c *dbPoolCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.maxOpen
	ch <- c.open
	ch <- c.inUse
	ch <- c.idle
	ch <- c.waitCnt
	ch <- c.waitSecs
}

func (c *dbPoolCollector) Collect(ch chan<- prometheus.Metric) {
	stats, ok := database.PoolStats()
	if !ok {
		ch <- prometheus.MustNewConstMetric(c.maxOpen, prometheus.GaugeValue, 0)
		ch <- prometheus.MustNewConstMetric(c.open, prometheus.GaugeValue, 0)
		ch <- prometheus.MustNewConstMetric(c.inUse, prometheus.GaugeValue, 0)
		ch <- prometheus.MustNewConstMetric(c.idle, prometheus.GaugeValue, 0)
		ch <- prometheus.MustNewConstMetric(c.waitCnt, prometheus.CounterValue, 0)
		ch <- prometheus.MustNewConstMetric(c.waitSecs, prometheus.CounterValue, 0)
		return
	}
	ch <- prometheus.MustNewConstMetric(c.maxOpen, prometheus.GaugeValue, float64(stats.MaxOpenConnections))
	ch <- prometheus.MustNewConstMetric(c.open, prometheus.GaugeValue, float64(stats.OpenConnections))
	ch <- prometheus.MustNewConstMetric(c.inUse, prometheus.GaugeValue, float64(stats.InUse))
	ch <- prometheus.MustNewConstMetric(c.idle, prometheus.GaugeValue, float64(stats.Idle))
	ch <- prometheus.MustNewConstMetric(c.waitCnt, prometheus.CounterValue, float64(stats.WaitCount))
	ch <- prometheus.MustNewConstMetric(c.waitSecs, prometheus.CounterValue, stats.WaitDuration.Seconds())
}

func init() {
	prometheus.MustRegister(
		httpRequestsTotal,
		httpRequestDuration,
		httpRequestsInFlight,
		newDBPoolCollector(),
	)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func routeTemplate(r *http.Request) string {
	if route := mux.CurrentRoute(r); route != nil {
		if tpl, err := route.GetPathTemplate(); err == nil && tpl != "" {
			return tpl
		}
	}
	return "unmatched"
}

// Middleware records request throughput, latency histograms, status codes, and concurrency.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		httpRequestsInFlight.Inc()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			httpRequestsInFlight.Dec()
			route := routeTemplate(r)
			status := strconv.Itoa(rec.status)
			httpRequestsTotal.WithLabelValues(r.Method, route, status).Inc()
			httpRequestDuration.WithLabelValues(r.Method, route, status).Observe(time.Since(start).Seconds())
		}()
		next.ServeHTTP(rec, r)
	})
}

// Handler returns the Prometheus scrape HTTP handler for /metrics.
func Handler() http.Handler {
	return promhttp.Handler()
}
