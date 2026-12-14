# railway-free-node

Zero-dependency Node web app.

- `GET /` → `ok`
- `GET /ws` → VLESS over WebSocket (TCP only)
- `GET /sub` → base64-encoded subscription with two nodes
  (美国加利福尼亚机房 / 新加坡机房)

## Environment variables (set on Railway, never commit secrets)

| Name | Value |
| --- | --- |
| `PORT` | `8080` |
| `UUID` | same UUID on both services |
| `SUB_TOKEN` | random token; subscription URL is `/sub?token=<SUB_TOKEN>` |
| `NODE_US_HOST` | public domain of the US West (California) service |
| `NODE_SG_HOST` | public domain of the Southeast Asia (Singapore) service |

## Deploy

Two Railway services from this repo: one in US West (California),
one in Southeast Asia (Singapore). Generate a public domain for each
with target port `8080`, then set the variables above on both services.
