# AxonFlow API Error Codes Reference

Complete reference for all error codes returned by AxonFlow APIs.

## Error Response Format

All API errors follow a consistent JSON format:

```json
{
  "success": false,
  "error": "Human-readable error message"
}
```

For validation errors with multiple issues:

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Request validation failed",
    "details": [
      {
        "field": "query",
        "message": "Query is required"
      },
      {
        "field": "client_id",
        "message": "Client ID must be alphanumeric"
      }
    ]
  }
}
```

## HTTP Status Codes

| Status | Category | Description |
|--------|----------|-------------|
| 200 | Success | Request processed successfully |
| 201 | Created | Resource created successfully |
| 400 | Client Error | Invalid request (validation failed) |
| 401 | Unauthorized | Authentication required or failed |
| 403 | Forbidden | Access denied (policy, tenant, permissions) |
| 404 | Not Found | Resource does not exist |
| 429 | Rate Limited | Too many requests |
| 500 | Server Error | Internal server error |
| 503 | Unavailable | Service starting or unavailable |

## Authentication Errors (401)

### Missing Credentials

```json
{
  "success": false,
  "error": "Authorization header required"
}
```

**Cause:** No `Authorization` header provided.

**Solution:** Include Basic authentication header with OAuth2-style credentials:
```bash
curl -H "Authorization: Basic $(echo -n 'your_client_id:your_client_secret' | base64)" ...
```

**Note:** `clientSecret` is optional when `DEPLOYMENT_MODE=community`.

---

### Invalid Credentials

```json
{
  "success": false,
  "error": "Authentication failed: invalid credentials"
}
```

**Cause:** Client credentials are malformed, expired, or revoked.

**Solution:**
- Verify the clientId and clientSecret are correct (check for copy/paste errors)
- Check credential expiration in the AxonFlow dashboard
- Contact support if the credentials should be valid

---

### Invalid User Token

```json
{
  "success": false,
  "error": "Invalid user token"
}
```

**Cause:** The `user_token` JWT is invalid, expired, or malformed.

**Solution:**
- Refresh the user token
- Verify the token is a valid JWT
- Check token expiration

---

### Invalid Client

```json
{
  "success": false,
  "error": "Invalid client"
}
```

**Cause:** The `client_id` is not registered or doesn't exist.

**Solution:**
- Verify the client ID is correct
- Register the client via the AxonFlow dashboard
- Check client configuration in the dashboard

---

### Credentials Invalid or Expired

```json
{
  "success": false,
  "error": "Credentials invalid or expired"
}
```

**Cause:** Client credentials have expired.

**Solution:** Generate new credentials in the AxonFlow dashboard.

## Authorization Errors (403)

### Tenant Mismatch

```json
{
  "success": false,
  "error": "Tenant mismatch"
}
```

**Cause:** User's tenant ID doesn't match the client's tenant ID.

**Solution:**
- Verify the user token is for the correct tenant
- Check client configuration in the dashboard

---

### Client Disabled

```json
{
  "success": false,
  "error": "Client disabled"
}
```

**Cause:** The client application has been disabled.

**Solution:** Enable the client in the AxonFlow dashboard.

---

### Policy Block

```json
{
  "success": false,
  "blocked": true,
  "block_reason": "Query contains PII (SSN detected)",
  "policy_info": {
    "policies_evaluated": ["pii-ssn"],
    "static_checks": ["ssn_pattern"]
  }
}
```

**Cause:** Request blocked by static or dynamic policy.

**Solution:**
- Review the `block_reason` for specific violation
- Modify the query to remove sensitive content
- Request policy exception if legitimate use case

---

### Permission Denied (MCP)

```json
{
  "success": false,
  "error": "Permission denied: service 'app-service' not authorized for connector 'postgres' operation 'delete'"
}
```

**Cause:** Service license doesn't include permission for the requested MCP operation.

**Solution:**
- Check service permissions in license configuration
- Request additional permissions from administrator

---

### Unauthorized Connector Access

```json
{
  "success": false,
  "error": "Unauthorized connector access"
}
```

**Cause:** Tenant doesn't have access to the requested MCP connector.

**Solution:** Request connector access from administrator.

---

### Hosted Route Not Available (Customer Portal)

```json
{
  "error": "This route is not available through the Hosted portal; send it to the AxonFlow agent, where it is metered",
  "code": "hosted_route_not_available"
}
```

**Cause:** On Hosted (Community SaaS), the Customer Portal's `/api/v1/*` proxy forwards a session's request straight to the orchestrator, past the Agent's Hosted meter. It therefore refuses the routes the Agent meters (#4835): today `POST /api/v1/plan` (plan generation, which calls the model) and `POST /api/v1/workflows/{id}/steps/{step_id}/gate` (the WCP step gate, a metered policy evaluation). Self-hosted and Enterprise portals forward them as before.

**Solution:** Send the request to the Agent with your Hosted credential, where it is metered as a governed event.

## Validation Errors (400)

### Invalid Request Body

```json
{
  "success": false,
  "error": "Invalid request body"
}
```

**Cause:** Request body is not valid JSON.

**Solution:**
- Validate JSON syntax
- Check for unescaped special characters
- Use a JSON validator

---

### Missing Required Field

```json
{
  "success": false,
  "error": "query field is required"
}
```

**Cause:** Required field missing from request.

**Required fields by endpoint:**
| Endpoint | Required Fields |
|----------|-----------------|
| `/api/request` | `query`, `client_id` |
| `/api/policy/pre-check` | `query`, `client_id` |
| `/api/audit/llm-call` | `context_id`, `client_id`, `provider`, `model`, `token_usage` |
| `/mcp/resources/query` | `client_id`, `connector` |
| `/mcp/tools/execute` | `client_id`, `connector`, `action` |

---

### Invalid or Expired Context

```json
{
  "success": false,
  "error": "Invalid or expired context"
}
```

**Cause:** Gateway Mode context has expired (5 minute TTL) or doesn't exist.

**Solution:**
- Call `/api/policy/pre-check` again to get a new context
- Ensure `/api/audit/llm-call` is called within 5 minutes of pre-check

---

### Invalid Timeout Format

```json
{
  "success": false,
  "error": "Invalid timeout format"
}
```

**Cause:** Timeout string is not a valid Go duration.

**Valid formats:**
- `"5s"` - 5 seconds
- `"30s"` - 30 seconds
- `"1m"` - 1 minute
- `"1m30s"` - 1 minute 30 seconds

## Not Found Errors (404)

### Connector Not Found

```json
{
  "success": false,
  "error": "Connector not found"
}
```

**Cause:** The requested MCP connector doesn't exist.

**Solution:**
- List available connectors: `GET /mcp/connectors`
- Verify connector name spelling
- Check if connector is installed

---

### Policy Not Found

```json
{
  "error": {
    "code": "NOT_FOUND",
    "message": "Policy not found"
  }
}
```

**Cause:** Policy ID doesn't exist for this tenant.

**Solution:**
- List policies to verify ID exists
- Check tenant ID is correct

---

### Execution Not Found

```json
{
  "success": false,
  "error": "Execution not found"
}
```

**Cause:** Workflow execution ID doesn't exist.

**Solution:** List executions to get valid IDs.

## Rate Limit Errors (429)

### Rate Limit Exceeded

```json
{
  "success": false,
  "error": "Rate limit exceeded"
}
```

**Headers:**
```
X-RateLimit-Limit: 1000
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 1705312200
```

**Cause:** Too many requests in the current time window.

**Solution:**
- Wait until `X-RateLimit-Reset` timestamp
- Implement exponential backoff
- Request rate limit increase

**Default Limits:**
| Endpoint | Limit |
|----------|-------|
| Standard | 1000/min |
| Pre-check | 5000/min |
| Bulk ops | 10/min |
| MCP | 500/min |

## Hosted Event ID Errors (409)

Hosted (Community SaaS with the paid gate) meters each governed request under
its event ID (`X-Axonflow-Event-ID`, else `X-Request-ID`).

```json
{
  "error": "hosted_event_already_processed",
  "message": "This event ID was already processed; send a new event ID to make a new request. AxonFlow does not store responses, so a processed event is not run or answered again."
}
```

| `error` | Cause | Solution |
|---------|-------|----------|
| `hosted_event_already_processed` | The event ID was already processed on a route that performs governed work (#4809, #4835): `/api/request` and `POST /v1/chat/completions` (a model call); `/mcp/resources/query` and `/mcp/tools/execute` (a connector action); and the orchestrator routes the Agent forwards that run the tenant's request, plan or workflow: `POST /api/v1/process`, `POST /api/v1/plan`, `POST /api/v1/plan/execute`, `POST /api/v1/plan/{id}/resume`, `POST /api/v1/workflows/execute` and `POST /api/v1/llm-providers/{name}/test`. AxonFlow stores no responses, so the event is not run or answered again. On a forwarded orchestrator route and on `/v1/chat/completions`, a request that never reached its upstream (the connection failed) is not counted, and its retry is a new request. On `/mcp/resources/query` and `/mcp/tools/execute` the event is counted once the connector is called, whatever the call's outcome. | Send a new event ID; it is metered as a new event. |
| `hosted_event_id_conflict` | The event ID was already used for a different request. | Use a new event ID for each distinct request. |
| `hosted_event_id_unverifiable` | The event ID was recorded under a meter key that is no longer configured, or before the keyed fingerprint, so it cannot be checked as a retry. | Send a new event ID. |

A replay of the same request on a policy-evaluation route (pre-check, decide,
check-input, check-output, the MCP check tools, and since #4835 the policy
tests `POST /api/policies/test`, `/api/v1/static-policies/test` and
`/api/v1/system-policies/test`, the orchestrator's policy simulation, impact
report and conflict analysis, the orchestrator's policy tests
`POST /api/v1/policies/test`, `/api/v1/policies/{id}/test`,
`/api/v1/dynamic-policies/{id}/test` and `/api/v1/tenant-policies/{id}/test`,
the WCP step gate and the WCP checkpoint
resumes) is answered again as an idempotent retry that adds no usage. It is refused while the minute's window of
new events is full and once the month's allowance is used up; a replay is not
itself counted in that window and is bounded by the per-credential request
limit every call passes. A replay of an earlier month's event is a new event of
this month.

### AuthZEN batches (`POST /api/v1/access/evaluation`)

AuthZEN meters one event per evaluation (#4835): a singular envelope is one
event under the request's event ID, and a plural envelope of N entries is N
events, entry `i` (0-based) stored under the event ID with the suffix `#<i>`
(`op-7#0`, `op-7#1`, ...). The suffix follows the stored form of the ID (an ID
longer than 255 bytes is stored as a keyed hash); where the suffix would take
an ID past 255 bytes, the suffixed ID is itself stored as a keyed hash. The N
events are reserved in one transaction, all or none, before any entry is
evaluated:

| Outcome | Response | Usage added |
|---------|----------|-------------|
| Every entry new, and they fit | the decision | N |
| An exact replay of the batch | the decision, answered again | 0 |
| A replay that adds entries | the decision | the new entries only |
| One entry changed under its ID | 409 `hosted_event_id_conflict`, nothing evaluated | 0 |
| One entry recorded under a retired meter key | 409 `hosted_event_id_unverifiable`, nothing evaluated | 0 |
| The new entries pass the month's allowance | 429 `hosted_monthly_limit_reached`, nothing evaluated | 0 |
| The new entries pass the minute's window | 429 with `Retry-After: 60`, nothing evaluated | 0 |
| Replays only, with the allowance used up or the window full | 429, as for a single replay | 0 |

A refused batch evaluates nothing and records no decision; a smaller batch that
fits is admitted.

## Server Errors (500/503)

### Internal Server Error

```json
{
  "success": false,
  "error": "Internal server error"
}
```

**Cause:** Unexpected server error.

**Solution:**
- Retry with exponential backoff
- Check AxonFlow status page
- Contact support with request ID

---

### MCP Registry Not Initialized

```json
{
  "success": false,
  "error": "MCP registry not initialized"
}
```

**Cause:** MCP system not ready (usually during startup).

**Solution:** Wait for service to fully initialize.

---

### Planning Engine Unavailable

```json
{
  "success": false,
  "error": "Multi-Agent Planning not available - Planning Engine not initialized"
}
```

**Cause:** MAP components not initialized (missing LLM configuration).

**Solution:**
- Verify LLM provider is configured
- Check orchestrator logs

---

### Query Execution Failed

```json
{
  "success": false,
  "error": "Query execution failed"
}
```

**Cause:** MCP connector query failed (database error, timeout, etc.).

**Solution:**
- Check connector health: `GET /mcp/connectors/{name}/health`
- Verify query syntax
- Check database connectivity

---

### LLM Routing Failed

```json
{
  "success": false,
  "error": "LLM routing failed: all providers failed"
}
```

**Cause:** All configured LLM providers returned errors.

**Solution:**
- Check provider status: `GET /api/v1/providers/status`
- Verify API keys are configured
- Check provider service status

## Tier Limit Errors (403)

### Policy Limit Exceeded

```json
{
  "error": {
    "code": "POLICY_LIMIT_EXCEEDED",
    "message": "Tenant policy limit reached (20). Upgrade to Evaluation tier for 50 policies.",
    "current_count": 20,
    "limit": 20,
    "tier": "community",
    "upgrade_path": "professional"
  }
}
```

**Cause:** You've reached the maximum number of tenant policies for your tier.

**Tier Limits:**
| Tier | Tenant Policy Limit |
|------|---------------------|
| Community | 20 |
| Evaluation | 50 |
| Enterprise | Unlimited |

**Solution:**
- Delete unused policies to free up quota
- Upgrade to Evaluation tier (free) for 50 policies: https://getaxonflow.com/evaluation-license
- Upgrade to Enterprise for unlimited policies

---

### Organization Tier Required

```json
{
  "error": {
    "code": "ORG_TIER_EVALUATION_OR_HIGHER",
    "message": "Organization policies require Evaluation tier or higher. Get a free Evaluation license at https://getaxonflow.com/evaluation-license",
    "tier": "community",
    "required_tier": "evaluation"
  }
}
```

**Cause:** Organization-wide policies are not available in Community tier.

**Tier Limits:**
| Tier | Org Policies |
|------|--------------|
| Community | 0 (not available) |
| Evaluation | 5 |
| Enterprise | Unlimited |

**Solution:**
- Get a free Evaluation license at https://getaxonflow.com/evaluation-license
- Or upgrade to Enterprise for unlimited org policies

---

### Organization Policy Limit Exceeded

```json
{
  "error": {
    "code": "ORG_POLICY_LIMIT_EXCEEDED",
    "message": "Organization policy limit reached (5). Upgrade to Enterprise for unlimited org policies.",
    "current_count": 5,
    "limit": 5,
    "tier": "evaluation",
    "upgrade_path": "enterprise"
  }
}
```

**Cause:** You've reached the maximum number of organization policies for Evaluation tier.

**Tier Limits:**
| Tier | Org Policy Limit |
|------|------------------|
| Community | 0 |
| Evaluation | 5 |
| Enterprise | Unlimited |

**Solution:**
- Delete unused org policies to free up quota
- Upgrade to Enterprise for unlimited org policies

---

### Custom Policy Connector Limit (retired)

v11 retired the custom-policy connector ceiling with the MCP dynamic-policy plane (PRD v11 §1.2). No edition caps the connectors a policy applies to, and no request returns `CONNECTOR_LIMIT_EXCEEDED`. The variable that chose the connectors under the old ceiling is retired with the plane's other variables: setting any of them refuses boot.

---

### Cost Estimate Limit Exceeded

```json
{
  "error": {
    "code": "COST_ESTIMATE_LIMIT_EXCEEDED",
    "message": "Cost estimate limit reached (10/day). Upgrade to Evaluation tier for 100 estimates/day.",
    "current_count": 10,
    "limit": 10,
    "tier": "community",
    "upgrade_path": "evaluation"
  }
}
```

**Cause:** You've exceeded the daily cost estimation limit for your tier.

**Tier Limits:**
| Tier | Cost Estimates/Day | Response Detail |
|------|-------------------|-----------------|
| Community | 10 | Aggregate total only |
| Evaluation | 100 | Full per-step breakdown |
| Enterprise | Unlimited | Full breakdown |

**Solution:**
- Wait until the next day for the limit to reset
- Upgrade to Evaluation tier (free) for 100 estimates/day with per-step breakdown
- Upgrade to Enterprise for unlimited estimates

---

### Pending Approval Limit Exceeded

**No shipped tier can produce this error.** It is documented because the code
is still defined and the mechanism is still enforced, not because a caller can
reach it.

Every tier entitled to create approvals (Professional, Enterprise, Enterprise
Plus) resolves to an unlimited pending-approval allowance, and every tier that
declares a finite allowance (Community, Free, Hosted Starter, Evaluation) is
refused by the licence-tier gate before it can create the first entry. The two
sets do not overlap, so the boundary is unreachable in any configuration. If a
future tier is both entitled and finitely capped, this is the error it would
return.

**What you will get instead:** a tier that is not entitled to create approvals
is refused at creation, not at a limit. On the workflow plane the step is held
and the response carries `approval_enqueue: "tier_disabled"` with no
`approval_id`; on the direct queue API the request is refused with `403`.

```json
{
  "error": {
    "code": "PENDING_APPROVAL_LIMIT_EXCEEDED",
    "message": "Pending approval limit reached (25). Resolve existing approvals or upgrade to a Professional, Enterprise or Enterprise Plus tier.",
    "current_count": 25,
    "limit": 25,
    "tier": "evaluation",
    "upgrade_path": "professional"
  }
}
```

**Cause:** the maximum number of concurrent pending approvals for the tier has
been reached. Unreachable today, for the reason above.

**Solution:**
- Approve or reject existing pending approvals to free up quota
- Upgrade to Professional or above for unlimited concurrent pending approvals

---

## Policy-Specific Errors

### PII Detection (Resolved Action: Redact)

When the resolved action for a matched PII policy is `redact` (its stored action, or an organization's `pii=redact` detection-posture override), PII is flagged for redaction rather than blocked. Shipped `pii-*` rows store `warn` or `log` for the request phase and `redact` for the response phase (`sys_pii_indonesia_ktp` stores `block`); since v11 no environment variable changes that. A redact response looks like:

```json
{
  "success": true,
  "approved": true,
  "requires_redaction": true,
  "policies": ["pii-ssn"],
  "policy_info": {
    "policies_evaluated": ["pii-ssn", "pii-credit-card", "pii-email"],
    "triggered_policies": ["pii-ssn"],
    "processing_time": "0.8ms"
  }
}
```

### PII Detection Block (Resolved Action: Block)

When the resolved action is `block` (an organization's `pii=block` detection-posture override, or a policy whose stored action is `block`), PII triggers a blocking response:

```json
{
  "success": false,
  "blocked": true,
  "block_reason": "PII detected: SSN pattern found in query",
  "policy_info": {
    "policies_evaluated": ["pii-ssn", "pii-credit-card", "pii-email"],
    "triggered_policies": ["pii-ssn"],
    "static_checks": ["ssn_pattern"],
    "processing_time": "0.8ms"
  }
}
```

**PII Types Detected:**
| Type | Pattern | Example Block |
|------|---------|---------------|
| SSN | `XXX-XX-XXXX` | "Show SSN 123-45-6789" |
| Credit Card | 16 digits | "Card 4111111111111111" |
| Email | `user@domain.com` | "Email me at user@example.com" |
| Phone | Various formats | "Call 555-123-4567" |
| IP Address | IPv4 format | "Server at 192.168.1.1" |
| IBAN | International bank | "IBAN DE89370400440532013000" |
| Passport | Country-specific | "Passport AB1234567" |
| DOB | Date patterns | "Born on 01/15/1990" |
| Driver License | State-specific | "License D123456789" |
| Bank Account | ABA routing | "Account 123456789" |

### Policy Block

```json
{
  "success": false,
  "error": "Request blocked by policy",
  "policy_info": {
    "allowed": false,
    "applied_policies": ["corpus:dynamic_policies:sys__dyn__debug__restrict"],
    "risk_score": 0,
    "required_actions": ["blocked: explicit_constraint"]
  },
  "engine": "anchored",
  "subject_type": "Client",
  "policy_bundle": "sha256:<the digest of the bundle that decided the request>",
  "verdict": "blocked"
}
```

**How the request was decided:** the anchored policy engine decides the request from the typed policies in force (ADR-065). `engine` names that engine, `subject_type` the type of principal it decided for, `policy_bundle` the digest of the policy set it decided under, and `verdict` is `blocked`. `applied_policies` names the policies that decided, and each entry of `required_actions` is `blocked: ` followed by the engine's reason code, here `explicit_constraint`. This route cannot hold a request, so a request a policy would hold for approval is withheld too, with an entry beginning `blocked: approval_required`. `risk_score` decides nothing: no score threshold blocks, holds or allows a request.

## Troubleshooting Guide

### Debug Checklist

1. **Verify authentication:**
   ```bash
   curl -I https://agent.getaxonflow.com/health \
     -H "Authorization: Basic $(echo -n 'your_client_id:your_client_secret' | base64)"
   ```

2. **Check service health:**
   ```bash
   curl https://agent.getaxonflow.com/health
   curl https://orchestrator.getaxonflow.com/health
   ```

3. **Validate request format:**
   ```bash
   echo '{"query":"test"}' | jq .
   ```

4. **Test with minimal request:**
   ```bash
   curl -X POST https://agent.getaxonflow.com/api/policies/test \
     -H "Content-Type: application/json" \
     -d '{"query": "Hello world"}'
   ```

### Common Issues

| Issue | Likely Cause | Solution |
|-------|--------------|----------|
| 401 on all requests | Missing/invalid credentials | Check `Authorization` header |
| 403 on specific queries | PII detection | Remove sensitive data |
| 503 after deploy | Service starting | Wait 30 seconds |
| Timeout errors | Slow LLM/DB | Increase timeout |
| Empty response | Request blocked | Check `block_reason` |

### Getting Help

If you encounter persistent errors:

1. **Include in support request:**
   - Request ID (if available)
   - Full error response
   - Request payload (sanitized)
   - Timestamp

2. **Contact:**
   - Email: support@getaxonflow.com
   - Slack: #axonflow-support
   - GitHub: https://github.com/getaxonflow/axonflow/issues
