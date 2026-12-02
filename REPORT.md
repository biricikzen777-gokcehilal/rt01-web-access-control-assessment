# RT-01: Web Application Access Control Security Assessment Report

**Author:** Biricik Zen Aydoğuş  
**Date:** December 2026  
**Program:** Cyber Security & Technology Development Program — Pentest & Red Team (Intermediate)  
**Target System:** OWASP Juice Shop (Docker Containerized Local Instance)

---

## 1. Executive Summary
This technical report presents the findings of a Role-Based Access Control (RBAC) security assessment conducted on a local multi-role web application (**OWASP Juice Shop**). The objective was to evaluate whether authorization boundaries are properly enforced across **Unauthenticated Guest**, **Standard Customer**, and **Administrator** roles.

While front-end route guards successfully blocked unauthenticated and standard users from accessing the administrative dashboard (`/administration`), backend REST API endpoints lacked proper server-side object-level ownership checks and input allow-listing. As a result, **one High-severity IDOR vulnerability** and **one Critical-severity Vertical Privilege Escalation vulnerability** were identified and verified.

---

## 2. Test Environment & Methodology
* **Application:** OWASP Juice Shop (`bkimminich/juice-shop`)
* **Deployment Architecture:** Isolated local Docker container (`localhost:3000`)
* **Testing Tools:** Chrome DevTools (Network & Console), Fetch API / JWT Inspection
* **Methodology:**
  1. Defined expected permissions per role in an Access Control Matrix.
  2. Tested horizontal and vertical access boundaries across UI routes and REST API endpoints.
  3. Documented Proof-of-Concept (PoC) requests, root causes, and remediation steps.

---

## 3. Role-Resource Access Control Matrix

| ID | Resource / Endpoint | Method | Guest | Customer | Admin | Observed Result | Status |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :---: |
| **AC-01** | `/#/administration` (Admin Panel UI) | `GET` | Deny (403) | Deny (403) | Allow (200) | Returned `403 Forbidden` for both Guest and Customer roles. | **PASS** |
| **AC-02** | `/rest/basket/{own_id}` (Own Basket) | `GET` | Deny (401) | Allow (200) | Allow (200) | Customer successfully retrieved own basket contents. | **PASS** |
| **AC-03** | `/rest/basket/1` (Admin Basket) | `GET` | Deny (401) | Deny (403) | Allow (200) | Customer retrieved Admin's basket (`HTTP 200`). | **FAIL (Finding #1)** |
| **AC-04** | `/api/Users/` (Register with `"role": "admin"`) | `POST` | Deny (403) | Deny (403) | Allow (201) | Unauthenticated request created an Admin user (`HTTP 201`). | **FAIL (Finding #2)** |

---

## 4. Detailed Technical Findings

### Finding #1: Broken Object Level Authorization / IDOR (`CWE-639`)
* **Severity:** High
* **Affected Endpoint:** `GET /rest/basket/{id}`
* **Description:** The basket retrieval endpoint validates that the incoming request contains a valid JWT token, but fails to verify whether the requested `id` parameter matches the authenticated user's assigned basket ID (`bid`).
* **Proof of Concept (PoC):**
  ```javascript
  fetch('/rest/basket/1', {
    headers: { 'Authorization': 'Bearer ' + localStorage.getItem('token') }
  }).then(r => r.json()).then(d => console.log("Extracted Basket Data:", d));
  ```
* **Observed Impact:** The server responded with `HTTP 200 OK` and leaked full product and quantity details belonging to Basket ID `1` (Administrator).
* **Remediation:** Implement strict server-side ownership verification before querying the database:
  ```javascript
  if (req.user.bid !== parseInt(req.params.id, 10)) {
    return res.status(403).json({ error: 'Access denied: Basket ownership mismatch.' });
  }
  ```

---

### Finding #2: Vertical Privilege Escalation via Mass Assignment (`CWE-269` / `CWE-915`)
* **Severity:** Critical
* **Affected Endpoint:** `POST /api/Users/`
* **Description:** The user registration API directly binds client-supplied JSON properties to the user database model without filtering privileged attributes such as `role`.
* **Proof of Concept (PoC):**
  ```javascript
  fetch('/api/Users/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: "hacker_admin@test.com",
      password: "Password123!",
      passwordRepeat: "Password123!",
      role: "admin"
    })
  }).then(r => r.json()).then(d => console.log("Created Account:", d));
  ```
* **Observed Impact:** The server created a new user account with `"role": "admin"` (`HTTP 201 Created`), granting full access to the previously restricted `/#/administration` dashboard.
* **Remediation:** Explicitly define an allow-list of user-editable fields (`email`, `password`) during registration and enforce `"role": "customer"` on the server side.

---

## 5. Retest & Verification Plan
Once the recommended backend patches are applied, the following verification checks must pass before closing the findings:

1. **IDOR Verification (`AC-03`):** Authenticate as a standard customer and execute `GET /rest/basket/1`. Expected outcome: `HTTP 403 Forbidden` with zero data leakage.
2. **Mass Assignment Verification (`AC-04`):** Submit `POST /api/Users/` containing `"role": "admin"`. Expected outcome: Either `HTTP 400 Bad Request` or account creation strictly downgraded to `"role": "customer"`, followed by `HTTP 403 Forbidden` when attempting to access `/#/administration`.
