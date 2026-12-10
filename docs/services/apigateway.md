# API Gateway REST API and WebSocket

**Status:** shipped (lab core for REST; lab lite for WebSocket)

REST API (API Gateway v1) lite: CreateRestApi / resource tree / PutMethod / PutIntegration (AWS_PROXY Lambda + MOCK) / CreateDeployment / CreateStage, Floci-shaped execute path. Method auth NONE, AWS_IAM, or CUSTOM/TOKEN/REQUEST Lambda authorizers. Usage plans and API keys with `x-api-key` enforcement, plus usage-plan throttle and quota on invoke.

WebSocket APIs (v2 ProtocolType WEBSOCKET) lite: `$connect` / `$disconnect` / `$default` AWS_PROXY routes, in-memory connections, HTTP lab stand-in (not a real `ws://` upgrade).

HTTP API remains under [apigatewayv2.md](apigatewayv2.md).

## REST API Implemented

| Area | Actions |
|------|---------|
| API | `CreateRestApi`, `GetRestApi`, `GetRestApis`, `DeleteRestApi` |
| Resource | `CreateResource`, `GetResources`, `DeleteResource` (root cannot be deleted) |
| Authorizer | `CreateAuthorizer`, `GetAuthorizer`, `GetAuthorizers`, `DeleteAuthorizer` (TOKEN / REQUEST Lambda) |
| Method | `PutMethod`, `GetMethod`, `DeleteMethod` (`authorizationType` NONE, AWS_IAM, CUSTOM, TOKEN, or REQUEST; `authorizerId` + `apiKeyRequired`) |
| Integration | `PutIntegration` / `GetIntegration` (`AWS_PROXY` Lambda, `MOCK`, or opt-in `HTTP_PROXY` / `VPC_LINK`) |
| Test invoke | `TestInvokeMethod` (`POST /restapis/{apiId}/resources/{resourceId}/methods/{method}`, the shape the CLI sends; runs the mock integration without a deployment, touches no stage state, non-mock is `BadRequestException`) |
| Deploy | `CreateDeployment` (optional `stageName` creates/updates stage), `CreateStage`, `GetStage` |
| API keys | `CreateApiKey`, `GetApiKey`, `GetApiKeys`, `DeleteApiKey` (plaintext value once on create; HMAC at rest) |
| Usage plans | `CreateUsagePlan`, `GetUsagePlan`, `GetUsagePlans`, `UpdateUsagePlan`, `DeleteUsagePlan`, `CreateUsagePlanKey`, `GetUsagePlanKeys`, `DeleteUsagePlanKey` |
| Invoke | `GET/POST http://127.0.0.1:4566/restapis/{apiId}/{stage}/_user_request_/{path}` |

Management uses SigV4 service `apigateway` on `/restapis/...`, `/apikeys`, and `/usageplans` (not `/v2/apis`). Execute is data-plane and does not require management SigV4.

### Method auth

| authorizationType | Runtime | Notes |
|-------------------|---------|-------|
| `NONE` | Open when listen is loopback, or with `NOCTAXRIS_ALLOW_OPEN_DATA_PLANE=1` | Same open-data-plane gate as HTTP API |
| `AWS_IAM` | SigV4 service `execute-api` | Identity `execute-api:Invoke` on method ARN |
| `CUSTOM` / `TOKEN` / `REQUEST` | Lambda authorizer | `authorizerId` required. TOKEN sends `{type,authorizationToken,methodArn}`; REQUEST sends REST REQUEST event. IAM policy Allow/Deny (or simple `isAuthorized`) fail closed. Without `authorizerCredentials`, Lambda resource policy must Allow `apigateway.amazonaws.com` |

### API keys and usage plans (lite)

| Gate | Behavior |
|------|----------|
| Method `apiKeyRequired=true` | Require header `x-api-key` matching an enabled API key associated (via usage plan key) with a usage plan that includes this API stage |
| Stage under a usage plan | Same `x-api-key` requirement (fail closed when key missing, disabled, or not associated) |
| CreateApiKey | Returns plaintext `value` once; only HMAC-SHA256 (master key) is stored |
| Missing or invalid `x-api-key` | HTTP 403, `Content-Type: application/json`, body `{"message":"Forbidden"}` |
| Usage-plan throttle | Token bucket from `throttle.rateLimit` (requests per second) and `throttle.burstLimit`. The lowest rate, then the lowest burst, wins when several plans apply |
| Usage-plan quota | Counter per key per UTC `DAY`, `WEEK` (Monday start), or `MONTH` window. The lowest `quota.limit` wins |
| No throttle and no quota | That plan does not meter |
| Limit exceeded | HTTP 429, `Content-Type: application/json`, body `{"message":"Limit Exceeded"}`. A store error on the counter denies the invoke |

`CreateUsagePlan` accepts `throttle.rateLimit`, `throttle.burstLimit`, `quota.limit`, and `quota.period` (`DAY`, `WEEK`, or `MONTH`). `UpdateUsagePlan` is `PATCH /usageplans/{id}` with `patchOperations` (`replace` or `remove` on `/throttle`, `/throttle/rateLimit`, `/throttle/burstLimit`, `/quota`, `/quota/limit`, `/quota/period`) or the same throttle and quota objects.

### Integrations

| type | Lab support |
|------|-------------|
| `MOCK` | Returns HTTP 200; body from `requestTemplates["application/json"]` when set, else `{"message":"OK"}` |
| `AWS_PROXY` | Lambda ARN or `arn:aws:apigateway:region:lambda:path/2015-03-31/functions/.../invocations`. Payload format is REST proxy 1.0. Without nested DinD, invoke returns 503 |
| `HTTP_PROXY` / `VPC_LINK` | Opt-in: `NOCTAXRIS_APIGW_HTTP_PROXY=1` plus `NOCTAXRIS_APIGW_HTTP_PROXY_ALLOWLIST` (hosts or http(s) URLs). URL entries match parsed scheme, host, and port (optional path prefix on that origin). Userinfo cannot retarget the host. Link-local/metadata/private need an allowlist entry naming that host. No redirect follow; pinned DialContext |

Without `credentials` on AWS_PROXY (or authorizer credentials), invoke requires a Lambda resource policy Allow for `apigateway.amazonaws.com` (`lambda:AddPermission`).

## HTTP_PROXY / VPC_LINK (opt-in)

Default deny on REST and HTTP API. See [configuration.md](../configuration.md) and [security-defaults.md](../security-defaults.md).

REST `HTTP_PROXY` and `VPC_LINK` drop `Authorization` on the upstream request when the value is SigV4 (`AWS4-HMAC-SHA256`). A non-SigV4 `Authorization` value is forwarded. The `x-api-key` check still reads the caller header.

## REST How to verify / CLI smoke

Shared Compose and env setup: [index.md](index.md#shared-verification).

```bash
# NONE methods need loopback listen, or NOCTAXRIS_ALLOW_OPEN_DATA_PLANE=1 under Compose.
API_ID=$(aws apigateway create-rest-api --name lab-rest --query id --output text --endpoint-url "$EP")
ROOT_ID=$(aws apigateway get-resources --rest-api-id "$API_ID" \
  --query 'items[?path==`/`].id' --output text --endpoint-url "$EP")
RES_ID=$(aws apigateway create-resource --rest-api-id "$API_ID" --parent-id "$ROOT_ID" \
  --path-part hello --query id --output text --endpoint-url "$EP")
aws apigateway put-method --rest-api-id "$API_ID" --resource-id "$RES_ID" \
  --http-method GET --authorization-type NONE --endpoint-url "$EP"
aws apigateway put-integration --rest-api-id "$API_ID" --resource-id "$RES_ID" \
  --http-method GET --type MOCK \
  --request-templates '{"application/json":"{\"message\":\"ok\"}"}' --endpoint-url "$EP"
aws apigateway create-deployment --rest-api-id "$API_ID" --stage-name dev --endpoint-url "$EP"
curl -s "http://127.0.0.1:4566/restapis/$API_ID/dev/_user_request_/hello"
```

TOKEN authorizer + API key (authorizer Lambda needs AddPermission or credentials PassRole):

```bash
AUTHZ_ID=$(aws apigateway create-authorizer --rest-api-id "$API_ID" --name tok \
  --type TOKEN --authorizer-uri "arn:aws:lambda:us-east-1:000000000001:function:authz" \
  --identity-source method.request.header.Authorization --query id --output text --endpoint-url "$EP")
aws apigateway put-method --rest-api-id "$API_ID" --resource-id "$RES_ID" \
  --http-method GET --authorization-type TOKEN --authorizer-id "$AUTHZ_ID" \
  --api-key-required --endpoint-url "$EP"
KEY_VAL=$(aws apigateway create-api-key --name lab --enabled --query value --output text --endpoint-url "$EP")
KEY_ID=$(aws apigateway get-api-keys --query 'items[0].id' --output text --endpoint-url "$EP")
PLAN_ID=$(aws apigateway create-usage-plan --name plan \
  --api-stages apiId="$API_ID",stage=dev --query id --output text --endpoint-url "$EP")
aws apigateway create-usage-plan-key --usage-plan-id "$PLAN_ID" --key-id "$KEY_ID" \
  --key-type API_KEY --endpoint-url "$EP"
curl -s -H "Authorization: Bearer t" -H "x-api-key: $KEY_VAL" \
  "http://127.0.0.1:4566/restapis/$API_ID/dev/_user_request_/hello"
```

Lambda AWS_PROXY (needs registered function + DinD; soft-skip when compute unavailable):

```bash
aws lambda add-permission --function-name hello --statement-id apigw-rest \
  --action lambda:InvokeFunction --principal apigateway.amazonaws.com --endpoint-url "$EP"
aws apigateway put-integration --rest-api-id "$API_ID" --resource-id "$RES_ID" \
  --http-method GET --type AWS_PROXY --integration-http-method POST \
  --uri "arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-1:000000000001:function:hello/invocations" \
  --endpoint-url "$EP"
```

## WebSocket Implemented

| Area | Support |
|------|---------|
| API | `CreateApi` with `ProtocolType=WEBSOCKET` (apigatewayv2 management under `/v2/apis`) |
| Routes | `$connect`, `$disconnect`, `$default` → AWS_PROXY Lambda |
| Route auth | `NONE` (open-data-plane gate) and `AWS_IAM` (`execute-api` SigV4) on lab invoke |
| Lab invoke | `POST http://127.0.0.1:4566/ws-api/{apiId}/{stage}/$connect|$disconnect|$default` |
| Management | `PostToConnection` via `POST /execute-api/{apiId}/{stage}/@connections/{connectionId}` (in-memory connection table) |

Not a full internet WebSocket gateway: no `ws://` upgrade on `:4566`. Soft-skip Lambda invoke when nested compute is down. WebSocket route `JWT` and `CUSTOM` (Lambda authorizer) are deferred: lab invoke returns `unsupported authorization` for those types until wired.

### WebSocket CLI smoke

```bash
aws apigatewayv2 create-api --name lab-ws --protocol-type WEBSOCKET \
  --route-selection-expression '$request.body.action' --endpoint-url "$EP"
# create integration + $connect/$disconnect/$default routes + stage, then:
curl -s -X POST "http://127.0.0.1:4566/ws-api/$API/\$default/\$connect"
```

## Deferred depth

- WebSocket route `JWT` and `CUSTOM` (Lambda) authorizers on `/ws-api/...` lab invoke (HTTP API JWT/CUSTOM remain available on `/http-api/...`)
- WAFv2 `AssociateWebACL` for REST API `restapis/...` ARNs (no REST execute enforce path yet; HTTP API / execute-api / AppSync / Function URL / ALB shapes associate and enforce)
- Authorizer result caching / identity validation expressions / Cognito user pool authorizers
- Usage plan per-method throttle overrides and quota offset
- Models, validators, gateway responses
- Method / integration response maps beyond MOCK default body
- Import/export OpenAPI, custom domains, base path mappings
- Real `ws://` upgrade and full connection fan-out

## Out of lab scope

- Full AWS REST feature parity (documentation parts, client certificates, canary stages)
- Invented HTTP API-style resource policies for REST (IAM invoke via `execute-api:Invoke` only)

## Will not ship (default)

- Open `HTTP_PROXY` / VPC link without `NOCTAXRIS_APIGW_HTTP_PROXY=1` and allowlist (will not ship; open SSRF class)
