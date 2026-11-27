# Synthetic Benchmark: `mini_payments`

Tiny synthetic benchmark application for offline evaluation smoke verification (`FR-H-1`, `FR-H-2`).

- **Boundaries:** `trust_boundary:internet` -> `trust_boundary:app-zone` -> `trust_boundary:db-zone`
- **Entry Points:**
  - `GET /health` (public, no authentication)
  - `POST /payments` (authenticated via `Depends(require_user)`, intentionally missing object ownership check)
- **Data Stores:** `datastore:payments-db` (`db-zone`)
