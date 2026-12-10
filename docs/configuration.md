# Configuration

All settings come from environment variables. Defaults favor a locked-down local lab.

## Environment variables

| Variable | Default | Meaning |
|----------|---------|---------|
| `NOCTAXRIS_LISTEN` | `127.0.0.1:4566` | Bind address (process). Only `localhost`, `127.0.0.0/8`, and `::1` count as loopback. Port-only (`:4566`), empty host, `0.0.0.0`, and `::` are non-loopback (all-interfaces). Compose overrides to `0.0.0.0:4566` inside the container so the published host port works. |
| `NOCTAXRIS_DATA_ROOT` | `/var/lib/noctaxris` | Persistent data directory |
| `NOCTAXRIS_MASTER_KEY_FILE` | sibling `$PARENT/$BASENAME-secrets/master.key` when empty | 32-byte master key path. Must stay outside `NOCTAXRIS_DATA_ROOT` unless `NOCTAXRIS_ALLOW_MASTER_KEY_IN_DATA_ROOT=1`. |
| `NOCTAXRIS_ALLOW_MASTER_KEY_IN_DATA_ROOT` | empty (off) | Set to `1` to allow `master.key` under the data root (historical `$DATA_ROOT/master.key` when `NOCTAXRIS_MASTER_KEY_FILE` is empty). Opt-in only; prefer a path outside the data root. |
| `NOCTAXRIS_TLS_CERT` | empty | PEM cert path (TLS only if both cert and key set) |
| `NOCTAXRIS_TLS_KEY` | empty | PEM key path |
| `NOCTAXRIS_ROOT_ACCESS_KEY_ID` | required | Bootstrap root access key id. The shipped `docker/.env.example` pair is refused when listen is non-loopback (including Compose `0.0.0.0`); generate unique values for Compose. |
| `NOCTAXRIS_ROOT_SECRET_ACCESS_KEY` | required | Bootstrap root secret (encrypted before disk). Same example-root refuse rule as the access key id. |
| `NOCTAXRIS_ACCOUNT_ID` | `000000000001` | 12-character account id |
| `NOCTAXRIS_SAML_IDP_METADATA` | empty | Path to SAML IdP metadata XML. When set, seeded into the store at startup for `AssumeRoleWithSAML`. |
| `NOCTAXRIS_SAML_IDP_NAME` | `default` | SAML provider name used when seeding metadata |
| `NOCTAXRIS_OIDC_ISSUER_ENABLE` | empty (off) | Set to `1` or `true` (any case) to serve an in-process OIDC issuer. Unset, empty, or any other value leaves discovery, JWKS, and token routes unregistered (404 before SigV4), even when `NOCTAXRIS_OIDC_ISSUER_URL` is set. |
| `NOCTAXRIS_OIDC_ISSUER_URL` | empty | OIDC issuer URL. When set with a client id, seeded for `AssumeRoleWithWebIdentity`. When the issuer enable flag is on, this URL is the in-process issuer (`iss`, discovery, and the route prefix) and is required. Example: `https://ci.example/`. |
| `NOCTAXRIS_OIDC_CLIENT_ID` | empty | OIDC audience / client id. Required when the issuer URL is set and the in-process issuer is off. Optional when the issuer is enabled and you do not want a startup provider seed. |
| `NOCTAXRIS_OIDC_CI_MINT` | empty (off) | Set to `1` or `true` (any case) so an unsigned `POST` on the issuer token path can mint a token. Requires the issuer enable flag. A request that includes `Authorization` still uses the signed root mint. |
| `NOCTAXRIS_OIDC_CI_SUB` | empty | Subject issued by the unsigned mint. Required when `NOCTAXRIS_OIDC_CI_MINT` is on. 1 to 128 characters from `A-Za-z0-9_.:@/-`. The caller cannot choose a different subject. |
| `NOCTAXRIS_OIDC_CI_AUD` | empty | Audience issued by the unsigned mint. Required when `NOCTAXRIS_OIDC_CI_MINT` is on. Same character rule as the subject. |
| `NOCTAXRIS_DOCKER_HOST` | empty | Nested DinD engine URL (Compose sets `tcp://noctaxris-engine:2376`). Empty disables DinD compute for unit tests (Lambda and nested data engines). Rejects `unix://`, `npipe://`, and `docker.sock`. Must be the default engine URL or an entry in `NOCTAXRIS_DOCKER_HOST_ALLOWLIST`. |
| `NOCTAXRIS_DOCKER_CERT_PATH` | empty | Directory with `ca.pem`, `cert.pem`, and `key.pem` for TLS to the engine (Compose sets `/certs/client`). Required whenever `NOCTAXRIS_DOCKER_HOST` is set. |
| `NOCTAXRIS_DOCKER_HOST_ALLOWLIST` | empty | Comma-separated exact `tcp://` URLs allowed in addition to `tcp://noctaxris-engine:2376`. |
| `NOCTAXRIS_IMAGE_PULL_ALLOWLIST` | empty | Comma-separated image reference prefixes allowed beyond the built-in lab pin list. A prefix whose first component names a registry host (it contains a dot or a port, such as `ghcr.io/kyaxris-labs/`) requires an `@sha256:` digest on the pulled reference. A bare namespace prefix is not digest-checked. |
| `NOCTAXRIS_ALLOW_REMOTE_JWKS` | empty | Set to `1` to allow non-lab JWT issuer JWKS fetch (API Gateway / AppSync / STS web identity). Fail-closed when unset. |
| `NOCTAXRIS_JWKS_HOST_ALLOWLIST` | empty | Comma-separated `host` or `host:port` entries required when remote JWKS is enabled. Private, loopback, link-local, and metadata targets are rejected. |
| `NOCTAXRIS_ALLOW_NONLOOPBACK_LISTEN` | empty | Set to `1` to allow non-loopback bind without TLS. Compose sets this for the container `0.0.0.0` binds while host publish stays `127.0.0.1:4566` and `127.0.0.1:8443`. Prefer TLS for any intentional non-loopback exposure. |
| `NOCTAXRIS_ALLOW_OPEN_DATA_PLANE` | empty | Set to `1` to allow Function URL / HTTP API `NONE` when listen is non-loopback (Compose leaves this unset; use `docker/compose.lab-open.yaml` overlay). Loopback listen allows `NONE` without this env. |
| `NOCTAXRIS_ALLOW_ANONYMOUS_S3` | empty | Set to `1` to allow unsigned path-style `GetObject` / `HeadObject` when a bucket policy Principal `"*"` / `{"AWS":"*"}` Allow or object canned ACL `public-read` grants the object. Default Compose leaves this unset. Does not open List/Put or other S3 APIs. |
| `NOCTAXRIS_FUNCTION_URL_CORS_ORIGINS` | empty | Comma-separated CORS AllowOrigins for Function URL `NONE` when `Cors.AllowOrigins` is omitted. Empty keeps lab default `*`. |
| `NOCTAXRIS_HTTP_API_ALLOW_SET_COOKIE` | empty | Set to `1` to pass `Set-Cookie` from HTTP API Lambda proxy responses (stripped by default with hop-by-hop headers). |
| `NOCTAXRIS_APIGW_HTTP_PROXY` | empty (off) | Set to `1` to allow API Gateway `HTTP_PROXY` / `VPC_LINK` integrations. Default rejects those types. |
| `NOCTAXRIS_APIGW_HTTP_PROXY_ALLOWLIST` | empty | Comma-separated hosts or http(s) URLs allowed as `HTTP_PROXY` / `VPC_LINK` IntegrationUri when proxy is on. URL entries match parsed scheme, host, and port (optional path prefix on that origin), not a raw string prefix. Userinfo cannot retarget the host. Link-local, metadata, loopback, and private hosts need an entry that names that host. Fetches do not follow redirects; dial uses a pinned DialContext. |
| `NOCTAXRIS_SNS_HTTP_EGRESS` | empty (off) | Set to `1` to honor `NOCTAXRIS_SNS_HTTP_ALLOWLIST` for SNS HTTP(S) subscriptions beyond the lab catcher. Unset/off: only `127.0.0.1:4566/_noctaxris/sns-http-catcher` (allowlist ignored). |
| `NOCTAXRIS_SNS_HTTP_ALLOWLIST` | empty | Comma-separated exact HTTP(S) URLs allowed beyond the lab catcher when `NOCTAXRIS_SNS_HTTP_EGRESS=1`. Listed URLs still reject private, loopback, link-local, and metadata hosts; delivery does not follow redirects. Ignored when egress is off. |
| `NOCTAXRIS_INJECT_HOST_GATEWAY` | disabled | Set to `1` to inject `host.docker.internal:host-gateway` ExtraHosts on nested Lambda function containers (in-function SDK labs). Prefer `docker/compose.lab-host-gateway.yaml` over changing the code default. |
| `NOCTAXRIS_PUBLISH_ADDR` | `127.0.0.1` | Host address for Compose port publish (`${NOCTAXRIS_PUBLISH_ADDR}:4566:4566` and `:8443:8443`). Use `0.0.0.0` only for short host-gateway lab sessions on Docker Desktop DinD; prefer TLS if exposing beyond loopback. |
| `NOCTAXRIS_INJECT_ECS_HOST_GATEWAY` | disabled | Set to `1` to inject `host.docker.internal:host-gateway` ExtraHosts on nested ECS / CodeBuild / Batch containers (Internal `noctaxris-ecs`). Prefer `docker/compose.lab-ecs-host-gateway.yaml` over changing the code default. Default off. |
| `NOCTAXRIS_NESTED_PORT_PUBLISH` | disabled | Set to `1` so nested data containers bind their listen port on the DinD engine host (`noctaxris-engine`). Prefer `docker/compose.lab-nested-ports.yaml`, which also publishes selected ports to `127.0.0.1` on the operator host (includes Neptune Gremlin `:8182` and Neo4j Bolt `:7687`). Default Compose leaves this off (no host DB/cache/broker ports). Mapping ports on the API service alone cannot reach DinD-internal engines. Nested wire is often PLAINTEXT / no AUTH on Internal net; loopback publish raises exposure (see [security-defaults](security-defaults.md)). |
| `NOCTAXRIS_REDIS_AUTH` | off | Set to `1` / `true` / `on` so nested ElastiCache and MemoryDB Valkey containers start with `--requirepass` matching the lab master secret (`noctaxris-cache-lab` / `noctaxris-memorydb-lab`). Default leaves Redis/Valkey without AUTH on Internal `noctaxris-data`. Does not invent multi-tenant Redis ACL users. |
| `NOCTAXRIS_NEPTUNE_ENGINE` | `gremlin` | Nested Neptune graph backend: `gremlin` (default `tinkerpop/gremlin-server`) or `neo4j` (`neo4j:5-community` Bolt `:7687`). Empty defaults to gremlin. Unknown values fail CreateDBCluster closed. Per-cluster override: query `GraphEngine` / `DbType` or tag `noctaxris:neptune-engine`. |
| `NOCTAXRIS_SHARED_KAFKA` | off | Set to `1` / `true` / `on` to bind MSK metadata to the shared DinD Redpanda singleton `noctaxris-lab-kafka` (`noctaxris-lab-kafka:9092`, PLAINTEXT; not multi-tenant ACLs). Unset, empty, `0`, `false`, or `off` keeps per-cluster `noctaxris-msk-<name>` containers. Any other value fails process start. |
| `NOCTAXRIS_SHARED_MQTT` | off | Set to `1` / `true` / `on` to start shared Mosquitto `noctaxris-lab-mqtt` and the API MQTT shadow bridge. Off leaves HTTP shadows only (no MQTT wire). Same strict bool parsing as shared Kafka. |
| `NOCTAXRIS_IOT_ENDPOINT_HOST` | empty | Host used in `iot:DescribeEndpoint` `endpointAddress`. Empty or an IP / `localhost` returns `127.0.0.1` (or that IP) for every endpoint type. A DNS hostname yields `data.iot.`, `data-ats.iot.`, `jobs.iot.`, and `credentials.iot.` prefixes for hosts-file and TLS SNI labs. Port is `4566` unless `NOCTAXRIS_IOT_TLS_LISTEN` is set, then DescribeEndpoint uses that listener's port. |
| `NOCTAXRIS_IOT_TLS_LISTEN` | empty | Dedicated IoT device HTTP / credentials TLS bind. Empty leaves those APIs on the main listener (device mTLS only if `NOCTAXRIS_TLS_CERT` / `NOCTAXRIS_TLS_KEY` are also set). Compose sets `0.0.0.0:8443` with loopback host publish. `ClientAuth` is `VerifyClientCertIfGiven` against the lab IoT CA so Python and `curl --cert` present the device cert. Non-loopback binds need `NOCTAXRIS_ALLOW_NONLOOPBACK_LISTEN=1`. Control plane and health stay HTTP `:4566`. |
| `NOCTAXRIS_BROKER_PORT_PUBLISH` | off | Set to `1` so shared Kafka/MQTT `StartDataPlane` may bind `:9092` / `:1883` on the DinD engine for Compose-network dial (`noctaxris-engine:1883` / `:9092`). Narrow gate: does not enable blanket nested DB/cache publish. `docker/compose.lab-brokers.yaml` sets shared Kafka/MQTT and this flag together. |
| `NOCTAXRIS_COMPUTE_RUNTIME` | `dind` | Nested compute path. Only `dind` (or unset) is accepted. Unknown values fail process start. Nested data engines use the same DinD path. |
| `NOCTAXRIS_RDS_DATA_PGX` | prefer on | Set to `0` / `false` / `off` to force RDS Data API nested CLI (skip wire dial for Postgres `pgx` and MySQL/MariaDB drivers). Default prefers wire dial against the nested data-plane DSN only, then falls back to nested `psql` / `mysql`. Transactions still require wire sessions. |
| `NOCTAXRIS_LAMBDA_ENDPOINT_URL` | `http://host.docker.internal:4566` when unset in compute | API URL injected into function containers for in-function SDK calls. |
| `NOCTAXRIS_CLOUDTRAIL_INJECT` | disabled | Set to `1` to enable lab-only `cloudtrail:InjectEvents` and `cloudtrail:InjectInsightsEvents` (`NoctaxrisCloudTrail.*`) for seeding forensic JSONL events. Default off returns AccessDenied. |
| `NOCTAXRIS_CLOUDTRAIL_TRUST_XFF` | disabled | Set to `1` to use the first `X-Forwarded-For` hop for CloudTrail-shaped audit `sourceIPAddress` only when the TCP peer is also covered by `NOCTAXRIS_TRUSTED_PROXIES`. Default uses TCP `RemoteAddr`. Authz `aws:SourceIp` always stays the peer address. |
| `NOCTAXRIS_TRUSTED_PROXIES` | empty | Comma-separated CIDRs (or bare IPs) whose peers may supply `X-Forwarded-For` for WAFv2 SourceIP matching and (with `NOCTAXRIS_CLOUDTRAIL_TRUST_XFF`) audit `sourceIPAddress`. Empty ignores XFF for those paths. |
| `NOCTAXRIS_CLOUDTRAIL_GZIP` | disabled | Set to `1` to gzip-compress CloudTrail trail delivery objects under the AWSLogs hive (`.json.gz`). Athena reads decompress by suffix/magic. |
| `NOCTAXRIS_ATHENA_ENGINE` | `auto` | Athena SQL engine: `auto` prefers DuckDB when `NOCTAXRIS_DUCKDB_URL` or nested DinD DuckDB is available then falls back in-process; `duckdb` fail-closed without engine; `inprocess` skips DuckDB. |
| `NOCTAXRIS_DUCKDB_URL` | empty | Pre-configured DuckDB HTTP base URL (skips nested `noctaxris-lab-duck` ensure). Used by Athena and CUR Parquet emit. |
| `NOCTAXRIS_DUCKDB_IMAGE` | `floci/floci-duck:0.3.0` | Allowlisted nested DuckDB HTTP shim image. |
| `NOCTAXRIS_DUCKDB_S3_ENDPOINT` | `http://host.docker.internal:4566` | Lab S3/API URL as seen from the DuckDB container. |
| `NOCTAXRIS_CUR_EMIT` | on | Set `0` / `off` / `false` to skip CUR S3 artifact writes on Put/Modify. |
| `NOCTAXRIS_GUARDDUTY_INJECT` | disabled | Set to `1` to enable lab-only `guardduty:InjectFindings` (`NoctaxrisGuardDuty.InjectFindings`). Default off returns AccessDenied. |
| `NOCTAXRIS_MACIE_INJECT` | disabled | Set to `1` to enable lab-only `macie2:InjectFindings` (`NoctaxrisMacie.InjectFindings`) including canned S3 object matches. Default off returns AccessDenied. |
| `NOCTAXRIS_VPCFLOW_INJECT` | disabled | Set to `1` to enable lab-only `ec2:InjectFlowLogs` (`NoctaxrisEC2.InjectFlowLogs`). Default off returns AccessDenied. |
| `NOCTAXRIS_LAB_FORENSICS` | disabled | Set to `1` to enable lab FreezeClock/UnfreezeClock/SetClock/BulkSeed (`NoctaxrisLab.*`). Default off returns AccessDenied. |
| `NOCTAXRIS_LAB_STANDALONE` | disabled | Set to `1` or `true` (either spelling, any case) to register `POST /_noctaxris/lab/accounts:seedStandalone` after SigV4. Unset, empty, or any other value leaves that path unregistered (404 before SigV4). |
| `NOCTAXRIS_SSM_LOCAL_EXEC` | disabled | Set to `1` or `true` to run SSM Run Command scripts as local `sh -c` processes when the target instance has no nested container. The child environment is only `PATH` and a temporary `HOME`. The script still runs as the server user and can read files that user can read. Default off keeps the nested-container requirement and fails the invocation with `nested compute unavailable`. The instance must still exist and be running. With this on, `StartInstances` promotes an engine-less instance to `running` (state only; nothing boots). |
| `NOCTAXRIS_EC2_PORT_PUBLISH` | disabled | Set to `1` or `true` with `NOCTAXRIS_EC2_PORT_PUBLISH_PORTS` (comma-separated container ports) to bind those ports on the DinD engine for nested EC2 instances. Default off. This does not publish the ports on the host. |
| `NOCTAXRIS_PUBLIC_URL` | empty | Pins the scheme and host advertised in short-lived ECR layer download URLs (for example `https://lab.example:4566`). Empty follows the request Host when it is a plain host or host:port and not loopback, and falls back to the listen address otherwise. `https` is used when the pinned URL is `https` or the API request is TLS. |
| `NOCTAXRIS_ROUTE53_QUERY_LOG_INJECT` | disabled | Set to `1` to enable lab Route 53 query log inject to CloudWatch Logs. Default off returns AccessDenied. |
| `NOCTAXRIS_COGNITO_INSECURE_CODES` | disabled | Set to `1` to restore Cognito lab stub confirmation codes (`123456` for forgot/attr-verify; any-non-empty `ConfirmSignUp`). Default off uses high-entropy single-use codes. |
| `NOCTAXRIS_STRIP_PRODUCT` | disabled | Set to `1` / `true` to serve open probes only at `/_lab/health`, `/_lab/ready`, and `/_lab/version` (same bodies as the product paths). Product `/_noctaxris/health|ready|version` are not registered. Distroless `/noctaxris healthcheck` probes `/_lab/ready` when this is on. ACM and IoT lab certificates use Organization `Lab` instead of `Noctaxris Lab`, unless `NOCTAXRIS_LAB_CERT_ORG` is set. `NOCTAXRIS_IOT_CA_CN`, when set, is the IoT CA common name. Generic XML error responses derive their namespace from the targeted service (S3 keeps its documented namespace, other modelled services get the service host, an unmapped request gets a neutral namespace), so a raw error body never carries the product name. Default keeps `/_noctaxris/*` probes, branded Organization, and the branded error namespace. |

## AWS CLI, SDK, and Prowler

Point clients at the loopback API. Use the same root pair as `NOCTAXRIS_ROOT_ACCESS_KEY_ID` / `NOCTAXRIS_ROOT_SECRET_ACCESS_KEY` (or an IAM user key created after start):

```bash
export AWS_ACCESS_KEY_ID="$NOCTAXRIS_ROOT_ACCESS_KEY_ID"
export AWS_SECRET_ACCESS_KEY="$NOCTAXRIS_ROOT_SECRET_ACCESS_KEY"
export AWS_DEFAULT_REGION=us-east-1
export AWS_ENDPOINT_URL=http://127.0.0.1:4566
export AWS_EC2_METADATA_DISABLED=true
```

`AWS_ENDPOINT_URL` is what boto3 and Prowler STS read when set. `AWS_EC2_METADATA_DISABLED=true` stops the SDK from stalling on instance metadata (`169.254.169.254`). There is no general `*.amazonaws.com` Host/SNI mux; keep the custom endpoint.

Enumerate bar: the process must start and list existing lab services (STS, IAM, S3, EC2, CloudTrail at least). Individual checks may fail or skip. The SDK Prowler smoke skips when `prowler` is not on `PATH` or `AWS_ENDPOINT_URL` / `NOCTAXRIS_ENDPOINT` is unset. Live `prowler aws` against a running instance is not executed in this cut.

Query protocol `Action=ListBuckets` stays unknown. boto3 lists buckets with REST `GET /`.

### IoT DescribeEndpoint, Jobs, and credentials

`DescribeEndpoint` (`GET /endpoint?endpointType=` or JSON 1.1 `AWSIotService.DescribeEndpoint`) returns lab `endpointAddress` values. Port is `4566` unless `NOCTAXRIS_IOT_TLS_LISTEN` is set, then that listener's port. Types: `iot:Data`, `iot:Data-ATS`, `iot:Jobs`, `iot:CredentialProvider`. Set `NOCTAXRIS_IOT_ENDPOINT_HOST` when you need distinct `data-ats.iot.` / `jobs.iot.` / `credentials.iot.` hostnames for hosts-file SNI labs.

```bash
aws iot describe-endpoint --endpoint-type iot:Data-ATS --endpoint-url "$AWS_ENDPOINT_URL"
aws iot describe-endpoint --endpoint-type iot:Jobs --endpoint-url "$AWS_ENDPOINT_URL"
aws iot describe-endpoint --endpoint-type iot:CredentialProvider --endpoint-url "$AWS_ENDPOINT_URL"
```

Jobs HTTP: `GET /things/{thingName}/jobs` (SigV4 service `iot-jobs-data`). Shadow REST uses `iotdevicegateway`. Those paths are not IoT when signed as `s3`. Credentials provider: mTLS `GET /role-aliases/{alias}/credentials` with `x-amzn-iot-thingname` matching the certificate thing (unsigned non-mTLS is 403; S3 GetObject on that key works when signed as `s3`). Live Mosquitto CONNECT smokes soft-skip when shared MQTT / engine flags are unset. ClientId equal to thing name is enforced by `AllowMQTTConnect` and by generated Mosquitto dynsec `clientid`.

JSON 1.1 `X-Amz-Target` requires credential-scope service to match the target API (`Credential should be scoped to correct service`). A short action signed for a service this server does not model is `NotImplemented` rather than a scope error that names service `unknown`. A short action on a modelled service that does not own that action stays `SignatureDoesNotMatch`. Signing names that differ from catalog prefixes are aliased (`apigateway` for `apigatewayv2`, `dynamodb` for `dynamodbstreams`, `tagging` for `tag`). Query signed as `iam` or `sts` must match those APIs (`CreateUser` scoped to `sts` is denied). Other Query `Action=` routes still use `verified.Service` or action prefix so Organizations `CreatePolicy`, Auto Scaling `DeletePolicy`, and SNS `TagResource` remap stay on their own scope. Lambda, EKS, Batch, Backup, Bedrock, and SESv2 REST paths require matching `verified.Service`.

### Cognito confirmation codes (`NOCTAXRIS_COGNITO_INSECURE_CODES`)

Default Cognito forgot-password, sign-up, and attribute-verify confirmation codes are random (8+ hex characters), single-use, and expire after one hour. `ConfirmForgotPassword`, `ConfirmSignUp`, and `VerifyUserAttribute` reject wrong or reused codes with `CodeMismatchException`.

Set `NOCTAXRIS_COGNITO_INSECURE_CODES=1` only for intentional insecure labs: ForgotPassword and attribute verify store fixed `123456`, and `ConfirmSignUp` accepts any non-empty code (previous stub behavior).

### Lab forensics helpers (`NOCTAXRIS_LAB_FORENSICS`)

When `NOCTAXRIS_LAB_FORENSICS=1`, SigV4 service `noctaxris-lab` accepts:

| Action | Behavior |
|--------|----------|
| `FreezeClock` / `UnfreezeClock` | Pin or clear the lab clock used for audit timestamps and similar lab time (SigV4 skew and STS/IoT/nested-compute temporary credential `ExpiresAt` still use real time) |
| `SetClock` | Set the lab clock to an ISO-8601 / RFC3339 instant. Does not extend ASIA session life past DurationSeconds |
| `BulkSeed` | Seed a named forensic scenario (`ScenarioId` required: `suspicious-login`, `s3-data-exfil`, `crypto-mining`) into CloudTrail JSONL and optional GuardDuty findings (canned shapes; not live traffic) |

Default off returns AccessDenied. These are Noctaxris lab extensions, not AWS public APIs.

### Standalone account (`NOCTAXRIS_LAB_STANDALONE`)

Off is the default. `POST /_noctaxris/lab/accounts:seedStandalone` is not registered, and a request for that path returns 404 before SigV4.

`NOCTAXRIS_LAB_STANDALONE=1` or `true` (any case) registers POST after SigV4. The caller must be a root access key of the management account `000000000001`. A root key of another account is denied (`AccessDenied`, `Not authorized to seed a standalone account.`). A key with `is_root` false is denied the same way. A method other than POST returns 404 before SigV4.

An empty body uses seed name `default`. A JSON object may set `name`. The name must be a valid IAM name: 1 to 64 characters matching `[\w+=,.@-]+`. An omitted `name`, or an empty string, uses `default`. A name that is only spaces, or any other name that fails that pattern, is `ValidationError`. A non-object body is `InvalidRequest`.

The route creates a new 12-digit account whose organization parent is `outside`, plus IAM user `admin` in that account. The user has an inline policy named `AdministratorAccess` that allows every action on every resource. The minted access key is a user key (`is_root` is false). Success is JSON with `accountId`, `userName`, `userArn`, `accessKeyId`, and `secretAccessKey`. The same seed name returns that stored key and secret. If the stored key is missing, is a root key, or belongs to a different account, the call returns `InternalFailure` and does not mint a replacement.

That user can call services in the new account. Cross-account S3, SQS, SNS, Lambda, and Secrets Manager calls still need an identity Allow and a resource policy Allow. `ListBuckets` returns buckets for the caller account only. S3 bucket names stay unique across accounts (`BucketAlreadyExists`).

Placement, SCP and RCP inheritance, AssumeRoot, and Organizations membership: [organizations](services/organizations.md). IAM policy document reads: [iam](services/iam.md).

### In-process OIDC issuer (`NOCTAXRIS_OIDC_ISSUER_ENABLE`)

Off is the default. `GET /.well-known/openid-configuration`, `GET /.well-known/jwks.json`, and `POST /token` are not registered on the issuer URL path. Those paths return 404 before SigV4, including when `NOCTAXRIS_OIDC_ISSUER_URL` is set.

`NOCTAXRIS_OIDC_ISSUER_ENABLE=1` or `true` (any case) serves that issuer on the API listener. The issuer URL is required. Its path is the route prefix. `https://ci.example/` uses `/.well-known/openid-configuration`, `/.well-known/jwks.json`, and `/token`. Discovery and JWKS are unsigned reads of the public key. `POST /token` that includes `Authorization` runs after SigV4 and allows only a root key of management account `000000000001`. A root key of another account, or a key with `is_root` false, is AccessDenied. A method other than POST on the token path, or a method other than GET on the discovery and JWKS paths, returns 404 before SigV4.

`NOCTAXRIS_OIDC_CI_MINT=1` or `true` (any case) accepts an unsigned POST on that same token path. Startup fails when the issuer flag is off, or when `NOCTAXRIS_OIDC_CI_SUB` or `NOCTAXRIS_OIDC_CI_AUD` is empty or outside the 1 to 128 character set `A-Za-z0-9_.:@/-`. An empty body is accepted. A JSON body whose `sub` or `aud` is empty, or equal to the configured value, is accepted. A different `sub` or `aud` is `400` with `{"error":"invalid_request"}` and nothing is signed. The issued token always uses the configured subject and audience. The signed root mint is unchanged and can still choose any valid subject.

The token body is a JSON object with `sub` and `aud`. Both are required. Each is 1 to 128 characters from `A-Za-z0-9_.:@/-`. `iss` in the body is ignored. The token `iss` is the configured issuer URL. `exp` is one hour. The response carries `id_token` and `access_token` (RS256) plus `expires_in` 3600. One RSA key is generated per data root at `oidc-issuer.pem` with mode `0600`. The private key is not logged and is not returned by discovery or JWKS.

`AssumeRoleWithWebIdentity` checks tokens for this issuer with that in-process key. Any other issuer still follows `NOCTAXRIS_ALLOW_REMOTE_JWKS` and `NOCTAXRIS_JWKS_HOST_ALLOWLIST`. Setting the issuer URL together with `NOCTAXRIS_OIDC_CLIENT_ID` still seeds an IAM OIDC provider at startup.

Federation is fail-closed. If these are unset and no IdP rows exist in the store, SAML/OIDC STS APIs deny with AccessDenied / InvalidIdentityToken rather than accepting unsigned tokens.

`NOCTAXRIS_ACCOUNT_ID`, root access key id, OIDC URL/client id, SAML provider name, and SAML metadata path are validated at startup (`internal/validate`). Invalid values fail process start.

## Data layout under `NOCTAXRIS_DATA_ROOT`

| Path | Role |
|------|------|
| `state.db` | SQLite accounts, users, keys, policies, roles, KMS, S3 bucket/object metadata, IdP config, Cognito pools, Gateway APIs, and other lab service rows |
| `oidc-issuer.pem` | RS256 private key for the opt-in in-process OIDC issuer. Created on first use when `NOCTAXRIS_OIDC_ISSUER_ENABLE` is on. Mode `0600`. Not logged. |
| `s3/` | Object bytes (path-style layout under account and bucket) |
| `cloudtrail/events.jsonl` | Audit trail |
| `bcm-exports/` | BCM Data Exports sample CSV/JSON under account folders |
| `lambda/` | Lambda zip contents shared with DinD via the `noctaxris-compute` Compose volume (not the API-only `noctaxris-data` volume) |
| `transfer/` | Transfer Family SFTP-shaped user sandboxes (`transfer/ACCOUNT/SERVER/home/USER/`) |
| `transcribe/` | Canned Transcribe transcript JSON under account folders |
| `ecr/` | Registry V2 blob/manifest content when the lab registry stores image layers on disk |

### Master key location

The AEAD master key is **not** colocated with ciphertext by default. When `NOCTAXRIS_MASTER_KEY_FILE` is empty, the process uses a sibling path outside the data root (for `NOCTAXRIS_DATA_ROOT=/var/lib/noctaxris`, that is `/var/lib/noctaxris-secrets/master.key`). On load and create, the file mode is enforced to `0600`; a world-readable key is refused after a best-effort `chmod 0600` (Unix hosts; Windows is best-effort ACL/`chmod` only).

Default Compose mounts `noctaxris-secrets` at `/var/lib/noctaxris-secrets` and sets `NOCTAXRIS_MASTER_KEY_FILE` there (writable for UID `65532` under `read_only: true`). To keep the historical `$DATA_ROOT/master.key` layout instead, set `NOCTAXRIS_ALLOW_MASTER_KEY_IN_DATA_ROOT=1` and point `NOCTAXRIS_MASTER_KEY_FILE` at the colocated path. Without that opt-in, any master key path under the data root fails process start. Loss of the master key makes sealed material unrecoverable.

**Single API replica only.** Do not run multiple Noctaxris API processes against one data root. SQLite sets `busy_timeout=5000` on every connection via the DSN. Multi-instance access is unsupported and can corrupt state. WAL is not enabled by default; one API process is the durable-lab posture. SQS receive/send serialize in-process so concurrent claims stay atomic without a global `_txlock=immediate` (which would deadlock nested writers such as CloudFormation → CreateBucket).

## Schema, backup, and upgrades

Schema evolution is additive (`CREATE TABLE IF NOT EXISTS`, `ALTER TABLE ... ADD COLUMN` with duplicate-column ignore). A `schema_version` marker row exists (currently `1`) for operators and tests; migrations remain independent `Ensure*` helpers and do not use that integer as a migration ledger. There is no down-migration.

Operator runbook (stop → tar volumes → restore verify → start, plus image-upgrade notes and the single-replica rule): [ops.md](ops.md).

## Docker / Compose

Files live under `docker/`:

- `Dockerfile`: multi-stage build (`golang:1.27.4-bookworm` → distroless nonroot), `CGO_ENABLED=0`
- `compose.yaml`: publish `${NOCTAXRIS_PUBLISH_ADDR:-127.0.0.1}:4566:4566` (default loopback), `noctaxris-data` for API sealed state, `noctaxris-secrets` for `master.key` (`NOCTAXRIS_MASTER_KEY_FILE`), `noctaxris-compute` for Lambda code (API RW, engine `:ro`), digest-pinned `docker:29-dind` / `busybox` init (chowns compute + secrets to UID `65532`), restricted DinD engine (`privileged: false` + caps/devices + `cgroup: host` + `/sys/fs/cgroup` rw + dockerd `--ipv6=false`), `read_only: true`, tmpfs `/tmp`, no `docker.sock`, no host publish of database/cache/search ports, healthchecks on API and engine. Privileged engine opt-in: `compose.engine-privileged.yaml`. Lab overlays: `compose.lab-open.yaml` (open data plane), `compose.lab-host-gateway.yaml` (Lambda ExtraHosts), `compose.lab-ecs-host-gateway.yaml` (ECS / CodeBuild / Batch ExtraHosts), `compose.lab-brokers.yaml` (shared Kafka/MQTT + `NOCTAXRIS_BROKER_PORT_PUBLISH`), `compose.lab-nested-ports.yaml` (selected nested data TCP on `127.0.0.1` via DinD engine, including `9092`/`1883` when shared brokers run)
- `.env.example`: sample root keys for local Compose

Copy `.env.example` to `.env`, set real lab keys, then:

```bash
docker compose -f docker/compose.yaml --env-file docker/.env up --build
curl http://127.0.0.1:4566/_noctaxris/health
curl http://127.0.0.1:4566/_noctaxris/ready
curl http://127.0.0.1:4566/_noctaxris/version
```

Expect liveness body `ok`, readiness body `ready`, and version body matching `VERSION` (e.g. `1.3.0`). Distroless probes use `/noctaxris healthcheck` inside the API container.

Root `.dockerignore` keeps `.env`, git metadata, and similar junk out of the build context.
