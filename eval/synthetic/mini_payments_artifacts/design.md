# Mini Payments Architecture Specification

## Overview
`Payments API Service` handles payment initiation (`POST /payments`) and lookup (`GET /payments/{payment_id}`).
`GET /health` is an unauthenticated health probe (`authn.required = false`).

## Data Sensitivity
`PaymentsDB` persists `financial` card transaction ledger rows and customer `pii` emails (`PaymentRecord`).

## Known Gaps Under Review
1. `GET /payments/{payment_id}` authenticates callers via JWT (`bearerAuth`) but lacks an object-level ownership check (`authz.object_level_check = false`) allowing caller A to read caller B's payment record (CWE-639).
2. `POST /payments` builds a legacy SQL query string without parameterized bindings when inserting payment audit memos (CWE-89).
