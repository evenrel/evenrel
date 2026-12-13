---
name: plystra-auth-admin
description: Build a management console for a self-hosted EvenRel deployment using the public deployment Operator and Space Member APIs. Use for identity administration UI, with separate sessions, scope, and permission checks for each area.
---

# Build a self-hosted EvenRel management console

Start with the README and generated OpenAPI from the EvenRel revision deployed by the
user. Select the endpoint and its stated operation, accepted subject, permission,
and proof requirements before designing the workflow. If the Skill was installed
separately, open these paths in the matching revision of the
[EvenRel repository](https://github.com/evenrel/evenrel).
[Setup and local ports](../../README.md) · [Operations](../../openapi/ops.json) ·
[Principal](../../openapi/principal.json) · [Server](../../openapi/server.json)

- **Deployment operations.** Use a session from the target deployment's operations
  listener. Start with the documented Operator bootstrap and sign-in workflow in the
  disposable instance. Use the operations API for supported directory, deployment,
  application review, and audit operations. Preserve private network admission, MFA,
  request-bound step-up, and each Operator's assigned capabilities.
- **Space governance.** Use a principal session that selects an active Member in the
  target instance. Use that session for its current Space and permitted Group scope.
  `GET /v1/me` supplies current account or Agent information, and active user
  memberships are available through `GET /v1/me/members`. Determine the selected
  Member from the authorized session and use the documented refresh flow to switch.
  Respect each mutation's current permissions, binding policy, and authority delta.

If a console backend mediates requests, bind the session and destination to the
verified instance and interaction plane. Keep application keys, confidential client
secrets, and backend-held Operator credentials on the server. Browser-provided
instance addresses, role names, and resource identifiers do not grant authority.
Let EvenRel decide each operation and show its denial, step-up, or unavailable result.
Retry a proof-bound request with the same operation and normalized target. Agent
approvals, when supported for that operation, are distinct from human step-up.

Exclude one-time credentials from automatic retries. Omit `Idempotency-Key`
for TOTP setup, backup code generation, Agent creation and key rotation, SCIM
directory creation and token rotation, and confidential OAuth client registration
and secret rotation. After a lost response, check current state and audit records
before requesting fresh credentials. For a directory edit that keeps the token,
retain the current version in `If-Match` on retries.

Exercise the Operator and Space workflows with real APIs on a clean development
instance. Verify permitted queries and a supported mutation, a Member from another
Space or Group, credentials sent to a different plane, loss of authority, and an
unavailable instance. Check the intended mutation and audit records after successful
requests and verify that denied requests leave the target untouched. Test any
confirmation or escalation with the real authority identifier and bounded proof from
EvenRel. Map each displayed action to an endpoint present in the deployed OpenAPI.

Prepare production changes for an authorized operator to review and confirm through
the deployment's existing controls. The same-origin hosted sign-in and consent
interaction uses the EvenRel principal listener.
