# Proxy Mode Guide

**Last Updated:** February 2026

**Platform Version:** 11.11.0 | **SDK Version:** 9.5.1

Proxy Mode is the simplest way to add governance to your AI applications. AxonFlow acts as a proxy between your application and LLM providers, handling policy enforcement, PII detection, rate limiting, and audit logging automatically.

## How It Works

```mermaid
sequenceDiagram
    participant App as Your Application
    participant SDK as AxonFlow SDK
    participant Agent as AxonFlow Agent
    participant Orch as Orchestrator
    participant LLM as LLM Provider

    App->>SDK: 1. protect(() => llm.call())
    SDK->>Agent: 2. Forward request
    Agent->>Agent: 3. Evaluate policies
    Agent->>Agent: 4. PII detection

    alt Policy Blocked
        Agent-->>SDK: 5a. Return error (blocked)
        SDK-->>App: Policy violation error
    else Policy Approved
        Agent->>Orch: 5b. Route to Orchestrator
        Orch->>LLM: 6. Make LLM call
        LLM-->>Orch: 7. LLM response
        Orch-->>Agent: 8. Return response
        Agent->>Agent: 9. Response filtering (PII redaction)
        Agent->>Agent: 10. Audit logging
        Agent-->>SDK: 11. Return filtered response
        SDK-->>App: Final response
    end
```

**Key Points:**
- Your app never talks to LLM providers directly
- All requests flow through AxonFlow Agent → Orchestrator → LLM
- Response filtering happens before data reaches your app
- Audit logging is 100% automatic

## Quick Start

### TypeScript

```typescript
import { AxonFlow } from '@axonflow/sdk';
import OpenAI from 'openai';

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const axonflow = new AxonFlow({
  endpoint: process.env.AXONFLOW_AGENT_URL,
  clientId: process.env.AXONFLOW_CLIENT_ID,
  clientSecret: process.env.AXONFLOW_CLIENT_SECRET
});

// Wrap any AI call with protect()
const response = await axonflow.protect(async () => {
  return openai.chat.completions.create({
    model: 'gpt-4',
    messages: [{ role: 'user', content: 'Analyze this data...' }]
  });
});
```

### Go

```go
import (
    "os"
    "github.com/getaxonflow/axonflow-sdk-go/v9"
)

client := axonflow.NewClient(axonflow.AxonFlowConfig{
    Endpoint:     os.Getenv("AXONFLOW_AGENT_URL"),
    ClientID:     os.Getenv("AXONFLOW_CLIENT_ID"),
    ClientSecret: os.Getenv("AXONFLOW_CLIENT_SECRET"),
})

// Proxy a governed LLM call
resp, err := client.ProxyLLMCall(
    userToken,
    "Analyze this data...",
    "chat",
    nil,
)
```

### Python

```python
import os
from axonflow import AxonFlow

async with AxonFlow(
    endpoint=os.environ["AXONFLOW_AGENT_URL"],
    client_id=os.environ["AXONFLOW_CLIENT_ID"],
    client_secret=os.environ["AXONFLOW_CLIENT_SECRET"]
) as client:
    response = await client.proxy_llm_call(
        user_token="user-jwt",
        query="Analyze this data...",
        request_type="chat"
    )
```

### Java

```java
import com.getaxonflow.sdk.AxonFlowClient;

AxonFlowClient client = AxonFlowClient.builder()
    .endpoint(System.getenv("AXONFLOW_AGENT_URL"))
    .clientId(System.getenv("AXONFLOW_CLIENT_ID"))
    .clientSecret(System.getenv("AXONFLOW_CLIENT_SECRET"))
    .build();

// Proxy a governed LLM call
var response = client.proxyLlmCall(
    userToken,
    "Analyze this data...",
    "chat",
    null
);
```

## When to Use Proxy Mode

### Ideal Use Cases

| Scenario | Why Proxy Mode |
|----------|----------------|
| **Greenfield projects** | Start with governance from day one |
| **Customer support chatbot** | Simple integration, automatic audit trail |
| **Compliance-heavy industries** | 100% automatic audit coverage for HIPAA, SOX, PCI |
| **Response filtering needed** | Automatic PII detection and redaction |
| **Internal Q&A assistant** | Zero-code governance |

### Architecture Comparison

```mermaid
flowchart LR
    subgraph Proxy["Proxy Mode"]
        A1[Your App] --> B1[AxonFlow Agent]
        B1 --> C1[Orchestrator]
        C1 --> D1[LLM Provider]
    end

    subgraph Gateway["Gateway Mode"]
        A2[Your App] --> B2[AxonFlow Agent]
        B2 --> A2
        A2 --> D2[LLM Provider]
    end
```

## Features

### 1. Automatic Policy Enforcement

All requests are checked against your policies before reaching the LLM:

```typescript
try {
  const response = await axonflow.protect(async () => {
    return openai.chat.completions.create({
      model: 'gpt-4',
      messages: [{ role: 'user', content: 'My SSN is 123-45-6789' }]
    });
  });
  // Shipped rows: an SSN match warns on the request (it proceeds) and is redacted in the response
  // Throws only when the resolved action is block: an org pii=block override, or a policy edited to block
} catch (error) {
  // Only when the resolved action is block: "Request blocked by AxonFlow: PII detected"
}
```

### 2. Automatic Audit Logging

Every request is logged for compliance - no additional code needed:

```typescript
const response = await axonflow.protect(async () => {
  return openai.chat.completions.create({ ... });
});

// Audit automatically includes:
// - Timestamp
// - User token
// - Request content (sanitized)
// - Response summary
// - Policies evaluated
// - Token usage
// - Latency metrics
```

### 3. Response Filtering (Enterprise)

PII in responses is automatically redacted:

```typescript
const response = await axonflow.protect(async () => {
  return openai.chat.completions.create({
    model: 'gpt-4',
    messages: [{ role: 'user', content: "What is John Smith's email?" }]
  });
});

// Response: "The customer's email is [EMAIL REDACTED]"
```

### 3a. In-line Redaction of the Prompt (11.6.0)

Under an organization's `pii=redact` detection posture, Proxy Mode (`POST /api/request`) masks the detected values in a prompt and forwards the **masked** text to the model. Before 11.6.0 it refused that request with `unsupported_obligation`. The response says what was masked:

```json
{ "success": true, "redacted": true, "redacted_fields": ["query", "context.system_prompt"] }
```

- This applies to prompt request types: `chat`, `llm_chat`, `completion`, `multi-agent-plan` and `generate-plan`.
- Every other request type (`sql`, `mcp-query`, `execute-plan` and the rest) runs or looks up its text exactly as sent, so masking a value would change the result. Such a request is still refused. The refusal's reason names `POST /api/v1/mcp/check-input` as the route that performs the redaction.
- The audit record stores the masked prompt, never the raw one.
- A client can discover the behaviour as `proxy_inline_redaction` in the agent's `/health` capabilities.

### 4. Rate Limiting

Automatic rate limiting per user/tenant:

```typescript
try {
  const response = await axonflow.protect(async () => {
    return openai.chat.completions.create({ ... });
  });
} catch (error) {
  if (error.code === 'RATE_LIMIT_EXCEEDED') {
    // Wait and retry
    console.log(`Retry after: ${error.retryAfter}ms`);
  }
}
```

### 5. LLM Provider Failover

Orchestrator automatically handles provider failover:

```mermaid
flowchart TD
    A[Request] --> B{Primary Provider}
    B -->|Success| C[Response]
    B -->|Failure| D{Fallback Provider}
    D -->|Success| C
    D -->|Failure| E[Error]
```

## Latency Considerations

Proxy Mode adds latency because requests route through AxonFlow:

| Deployment | Additional Latency | Total Overhead |
|------------|-------------------|----------------|
| Public endpoint | ~50-100ms | Higher |
| VPC endpoint | ~10-20ms | Lower |
| Same-region | ~5-15ms | Minimal |

```mermaid
flowchart LR
    subgraph Latency["Latency Breakdown"]
        A[Request] -->|10-20ms| B[Agent]
        B -->|5-10ms| C[Policy Check]
        C -->|varies| D[LLM Call]
        D -->|5-10ms| E[Response Filter]
        E --> F[Response]
    end
```

For latency-sensitive applications, consider [Gateway Mode](./gateway-mode.md).

## Error Handling

```typescript
try {
  const response = await axonflow.protect(async () => {
    return openai.chat.completions.create({ ... });
  });
  console.log('Success:', response);
} catch (error) {
  switch (error.code) {
    case 'POLICY_VIOLATION':
      console.log('Policy violation:', error.message);
      break;
    case 'RATE_LIMIT_EXCEEDED':
      console.log('Rate limited, retry after:', error.retryAfter);
      break;
    case 'PII_DETECTED':
      console.log('PII detected in request');
      break;
    default:
      console.error('Error:', error);
  }
}
```

## Configuration

```typescript
const axonflow = new AxonFlow({
  endpoint: process.env.AXONFLOW_AGENT_URL,
  clientId: process.env.AXONFLOW_CLIENT_ID,
  clientSecret: process.env.AXONFLOW_CLIENT_SECRET,
  timeout: 30000,            // Request timeout in ms
  retry: {
    enabled: true,
    maxAttempts: 3,
    delay: 1000
  }
});
```

## Comparison with Gateway Mode

| Feature | Proxy Mode | Gateway Mode |
|---------|------------|--------------|
| Integration Effort | Minimal | Moderate |
| Code Changes | Wrap existing calls | Pre-check + Audit |
| Latency Overhead | Higher (~50-100ms) | Lower (~10-20ms) |
| Response Filtering | Yes | No |
| Audit Coverage | 100% automatic | Manual (call audit API) |
| LLM Control | Limited (AxonFlow routes) | Full (you choose) |
| Best For | Simple apps, compliance | Frameworks, performance |

**Note on SDK methods:** The `protect()` wrapper shown in the TypeScript examples above is only available in the TypeScript SDK. For Go, Python, and Java, use the canonical proxy methods (`ProxyLLMCall`, `proxy_llm_call`, `proxyLlmCall`) as shown in the Quick Start section.

## Next Steps

- [Choosing a Mode](./choosing-a-mode.md) - Decision guide for Proxy vs Gateway
- [Gateway Mode Migration Guide](./gateway-mode.md) - For lowest latency
- [PII Detection](./pii-detection.md) - Configure PII patterns
