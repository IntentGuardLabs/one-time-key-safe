# 03 — API Contract: {{SERVICE_NAME}}

## Changelog
<!-- - YYYY-MM-DD: Initial scaffold from codebase -->

## Service Overview

| Property | Value |
|----------|-------|
| Base URL | `https://api.example.com` |
| Auth | API key in header / .env |
| Rate Limit | X calls/sec |
| Free Tier Constraints | — |
| CORS | Yes/No |

## Endpoints Used

### Endpoint 1: Short Description

**Request**
```
GET /path/{param}?query=value

Headers:
  Authorization: Bearer {API_KEY}
```

**Response (success)**
```json
{
  "field": "example_value",
  "nested": {
    "field": 123
  }
}
```

**Response (error)**
```json
{
  "error": {
    "code": 429,
    "message": "Rate limit exceeded"
  }
}
```

**Fields we extract**:
| Response field | Maps to data contract field | Notes |
|---------------|---------------------------|-------|
| `field` | `ModuleOutput.field` | — |
| `nested.field` | `ModuleOutput.nestedField` | Renamed for clarity |

**Rate limit handling**: Retry with backoff / skip / queue

---

### Endpoint 2: Short Description

<!-- Same structure as above -->

---

## Key Rules

- Every external API call in the codebase must correspond to an entry in this file
- If the API behaves differently than documented here, update this file FIRST
- Field names in code must match what's documented in the "Fields we extract" table
