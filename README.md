# RT-01: Web Application Access Control Security Assessment

**Author:** Biricik Zen Aydoğuş  
**Program:** Cyber Security & Technology Development Program (Dec 2026) — Pentest & Red Team (Intermediate)  
**Target Environment:** OWASP Juice Shop (Containerized via Docker on `localhost:3000`)

---

## 📋 Project Overview
This repository contains the Role-Based Access Control (RBAC) test matrix, vulnerability findings, proof-of-concept (PoC) validations, remediation guidelines, and retest verification plan for **RT-01**. The assessment evaluates authorization boundaries across three distinct user roles: **Unauthenticated Guest**, **Standard Customer**, and **Administrator**.

---

## 🔐 Role-Resource Access Control Matrix

| Resource / Endpoint | Expected (Guest) | Expected (Customer) | Expected (Admin) | Observed Behavior & Status |
| :--- | :---: | :---: | :---: | :--- |
| `GET /#/administration` (Admin UI) | ❌ Denied (403) | ❌ Denied (403) | ✅ Allowed (200) | **PASS** — Properly restricted via UI/Route guard (`403 Forbidden`). |
| `GET /rest/basket/{id}` (Own Basket) | ❌ Denied (401) | ✅ Allowed (200) | ✅ Allowed (200) | **PASS** — Authenticated users can view their own basket. |
| `GET /rest/basket/1` (Other User's Basket) | ❌ Denied (401) | ❌ Denied (403) | ✅ Allowed (200) | **FAIL (Finding #1)** — Standard customer accessed Admin's basket (`IDOR`). |
| `POST /api/Users/` (Set `"role": "admin"`) | ❌ Denied (403) | ❌ Denied (403) | ✅ Allowed (201) | **FAIL (Finding #2)** — Unprivileged user registered an Admin account (`Privilege Escalation`). |

---

## 🚨 Summary of Findings

### Finding #1: Broken Object Level Authorization / IDOR (`CWE-639`)
* **Severity:** High
* **Description:** The `/rest/basket/{id}` endpoint relies solely on valid JWT authentication without verifying whether the requested basket `id` belongs to the authenticated user's session.
* **Impact:** Any authenticated customer can enumerate basket IDs (e.g., `/rest/basket/1`) and inspect items belonging to other users or administrators.
* **Remediation:** Enforce server-side ownership validation (`req.user.bid === requestedBasketId`) before returning basket objects.

### Finding #2: Vertical Privilege Escalation via Mass Assignment (`CWE-269` / `CWE-915`)
* **Severity:** Critical
* **Description:** The user registration API (`POST /api/Users/`) accepts client-supplied `role` parameters in the JSON request body without sanitization or server-side allow-listing.
* **Impact:** An attacker can bypass the standard registration form and supply `"role": "admin"` to gain full administrative privileges.
* **Remediation:** Strip or ignore privileged fields (`role`, `isAdmin`) from incoming registration payloads and hardcode the default role (`customer`) on the backend.

---

## 🔄 Retest & Verification Protocol
Following the implementation of server-side ownership checks and payload allow-listing:
1. **IDOR Retest:** Re-issuing `GET /rest/basket/1` using a standard customer JWT must return `HTTP 403 Forbidden`.
2. **Privilege Escalation Retest:** Re-issuing `POST /api/Users/` with `"role": "admin"` must either reject the request (`HTTP 400/403`) or ignore the parameter and assign `"role": "customer"`.

---

## 📄 Full Technical Report
For complete step-by-step execution details, test scripts, and visual evidence screenshots, please refer to the full report included in this repository:
* [`RT01_Erisim_Kontrolu_Raporu_Biricik_Zen_Aydogus.pdf`](./RT01_Erisim_Kontrolu_Raporu_Biricik_Zen_Aydogus.pdf)
