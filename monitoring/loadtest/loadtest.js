import http from 'k6/http';
import { check } from 'k6';

const BASE_URL = __ENV.BASE_URL || 'http://app:4000';
const PEAK_VUS = Number(__ENV.PEAK_VUS || 100);
const HOLD_DURATION = __ENV.HOLD_DURATION || '30s';

export const options = {
  stages: [
    { duration: '10s', target: Math.max(10, Math.round(PEAK_VUS * 0.25)) },
    { duration: '15s', target: PEAK_VUS },
    { duration: HOLD_DURATION, target: PEAK_VUS },
    { duration: '10s', target: Math.round(PEAK_VUS * 1.5) },
    { duration: '10s', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<500'],
  },
};

export default function () {
  // 1. Lightweight health endpoint (measures pure Go HTTP server & routing capacity)
  const homeRes = http.get(`${BASE_URL}/Home`);
  check(homeRes, {
    'GET /Home status is 200': (r) => r.status === 200,
  });

  // 2. Live PostgreSQL query endpoint (measures API + DB pool capacity without mutating data)
  const bootRes = http.get(`${BASE_URL}/api/v1/auth/bootstrap-status`);
  check(bootRes, {
    'GET /bootstrap-status status is 200': (r) => r.status === 200,
  });
}
