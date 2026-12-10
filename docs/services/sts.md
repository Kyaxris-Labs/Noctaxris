# STS

**Status:** shipped

All 11 STS actions are routed. Federation is fail-closed without configured IdP. Lab MFA applies to `GetSessionToken`.

## Implemented

| Action | Behavior |
|--------|----------|
| `GetCallerIdentity` | After SigV4 only (no IAM permission check) |
| `AssumeRole` | Temp credentials, trust evaluation, cross-account dual eval when needed |
| `GetSessionToken` | Lab MFA token (not RFC 6238 TOTP). Requires long-term IAM user or root credentials (not temporary/role). Does not require `sts:GetSessionToken` after SigV4 |
| `GetFederationToken` | Calling IAM user identity ∩ session policy (empty session → no identity permissions) |
| `AssumeRoleWithSAML` | Crypto against configured SAML IdP (no SigV4). The response root is `AssumeRoleWithSAMLResult` |
| `AssumeRoleWithWebIdentity` | Crypto against configured OIDC issuer (no SigV4). The response root is `AssumeRoleWithWebIdentityResult`, with `SubjectFromWebIdentityToken`, `Audience`, and `Provider` (the token `iss`) when the verified token carries them |
| `AssumeRoot` | A non-root principal in the management account, with `sts:AssumeRoot`, into an account that has a `SUCCEEDED` `CreateAccount` request. `TaskPolicyArn.arn` must be one `arn:aws:iam::aws:policy/root-task/` policy. Duration defaults to 900 seconds and must be 0 through 900 (0 uses 900). The minted member credential is a root session limited to that task policy. A standalone account is not a member, so AssumeRoot cannot target it |
| `DecodeAuthorizationMessage` | Lab decode path |
| `GetAccessKeyInfo` | Lab access-key info |
| `GetDelegatedAccessToken` | Fail-closed stub |
| `GetWebIdentityToken` | Fail-closed stub |

Session policies intersect via `EvaluateWithSession` / `EvaluateFull`. Temporary credentials require `X-Amz-Security-Token` on later SigV4 calls. Minted `ASIA` access key ids are 20 characters with uppercase hex after the prefix (same generator as IAM `AKIA`). IoT credentials provider and nested compute role sessions use that same store mint.

### Authz notes

Most STS control-plane actions use `EvaluateFull` (identity, boundary, session, SCP, RCP). `GetCallerIdentity` skips IAM Evaluate after successful SigV4. SAML and web-identity federation skip SigV4 and require configured IdP metadata or OIDC issuer. Without IdP, those paths deny. `AssumeRoleWithWebIdentity` JWT verify requires `exp` (missing or expired fails closed) and rejects not-yet-valid `nbf` when present.

`GetSessionToken` must be called with long-term credentials. Sessions it mints cannot call IAM unless MFA was used to mint them, and cannot call STS except `AssumeRole` and `GetCallerIdentity`.

Cross-account `AssumeRole` uses `EvaluateCrossAccount` (caller identity plus role trust). `ExternalId` populates `sts:ExternalId` for trust Conditions. `SourceIdentity` is 2 to 64 characters from `A-Z`, `a-z`, `0-9`, and `=,.@-`. Setting it the first time requires `sts:SetSourceIdentity` on the role. The value is stored on the temporary key and is sent on later requests as `sts:SourceIdentity` and `aws:SourceIdentity`. A chained assume keeps that value. A request that names a different value is `AccessDenied`. Assumed-role sessions load identity policies from the IAM role ARN (not the STS session ARN), so role attachments apply to SigV4 calls that use temporary credentials.

Role chaining: callers with a session token (or Role/Federated principal) cannot request `DurationSeconds` greater than 3600. Role `MaxSessionDuration` (CreateRole, default 3600, max 43200) caps all AssumeRole mints.

`AssumeRoleWithSAML` and `AssumeRoleWithWebIdentity` apply the same duration rules. An explicit `DurationSeconds` must be between 900 and 43200 and within the role's `MaxSessionDuration`; a value above that limit is a `ValidationError`. With no `DurationSeconds`, the mint uses the one hour default, capped by `MaxSessionDuration`.

AssumeRole `Expiration` is wall-clock mint time plus `DurationSeconds` (default 3600, min 900). GetSessionToken and GetFederationToken stamp the same way with the lab default of one hour. AssumeRoot defaults to 900 seconds. Nested Lambda, ECS, CodeBuild, and Batch role sessions (`mintRoleSessionEnv`) use that same wall-clock default. Lab `SetClock` / `FreezeClock` still apply to CloudTrail `eventTime` and other forensic stamps. SigV4 skew and `authn.Verify` session expiry stay on real time, so a future lab clock cannot keep ASIA keys valid after that duration. Expired session tokens fail closed (`InvalidClientTokenId`).

Session policy documents intersect: each document must Allow on its own. `AssumeRole`, `GetFederationToken`, `AssumeRoleWithSAML`, and `AssumeRoleWithWebIdentity` collect the inline `Policy` parameter and `PolicyArns` members. A present session policy constrains a root `GetFederationToken` caller. An omitted federation policy leaves that caller's permissions. `AssumeRoleWithSAML` loads the SAML provider from the role account.

`AssumeRoleWithSAML` / `AssumeRoleWithWebIdentity` match trust `Principal.Federated` against the IdP ARN (account-root `AWS` principals do not over-allow federation callers). SAML verify is a lab subset: SignedInfo RSA, Reference DigestValue over the Assertion with Signature removed, Conditions time window, and Audience matching metadata `entityID` (not exclusive C14N). Web identity trusts can Condition on `{issuer-host}:sub` / `:aud` and, for GitHub Actions issuers, `token.actions.githubusercontent.com:*` claim keys populated from the verified JWT. OIDC providers store the full `ClientIDList` (and thumbprints for honesty; JWKS verify does not check thumbprints).

When `NOCTAXRIS_OIDC_ISSUER_ENABLE` is on, tokens whose issuer is `NOCTAXRIS_OIDC_ISSUER_URL` verify with the data-root RS256 key. Any other issuer still uses remote JWKS rules. The flag defaults off. `NOCTAXRIS_OIDC_CI_MINT` defaults off. When it is on, an unsigned POST to the issuer token path issues only the configured subject and audience. A signed POST still requires the management account root and can choose the subject. See [configuration](../configuration.md) and [security-defaults](../security-defaults.md).

## How to verify / CLI smoke

Shared Compose and env setup: [index.md](index.md#shared-verification). Create `LabRole` first (see [iam.md](iam.md)).

```bash
aws sts get-caller-identity --endpoint-url "$EP"

aws sts assume-role \
  --role-arn arn:aws:iam::000000000001:role/LabRole \
  --role-session-name lab \
  --endpoint-url "$EP"

aws sts get-session-token --endpoint-url "$EP"

# Fail-closed without IdP (expect AccessDenied / IdP not configured):
aws sts assume-role-with-web-identity \
  --role-arn arn:aws:iam::000000000001:role/LabRole \
  --role-session-name wid \
  --web-identity-token eyJhbGciOiJub25lIn0.e30. \
  --endpoint-url "$EP"
```

MFA and `GetSessionToken` (lab token, not RFC 6238 TOTP). After IAM `CreateVirtualMFADevice`, `Base32StringSeed` is hex-encoded seed bytes. Token is the first 6 hex chars of `sha256(seed + ":" + unixMinute)`.

```bash
aws iam create-user --user-name mfa-user --endpoint-url "$EP"
MFA_KEYS=$(aws iam create-access-key --user-name mfa-user --endpoint-url "$EP" --output json)
MFA_AKID=$(echo "$MFA_KEYS" | python3 -c 'import sys,json; print(json.load(sys.stdin)["AccessKey"]["AccessKeyId"])')
MFA_SECRET=$(echo "$MFA_KEYS" | python3 -c 'import sys,json; print(json.load(sys.stdin)["AccessKey"]["SecretAccessKey"])')

MFA_JSON=$(aws iam create-virtual-mfa-device --endpoint-url "$EP" --output json)
SERIAL=$(echo "$MFA_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["VirtualMFADevice"]["SerialNumber"])')
SEED_HEX=$(echo "$MFA_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["VirtualMFADevice"]["Base32StringSeed"])')
aws iam enable-mfa-device --user-name mfa-user --serial-number "$SERIAL" --endpoint-url "$EP"

TOKEN=$(python3 -c "import hashlib,time; seed=bytes.fromhex('$SEED_HEX'); m=int(time.time())//60; print(hashlib.sha256(seed+b':'+str(m).encode()).hexdigest()[:6])")

AWS_ACCESS_KEY_ID="$MFA_AKID" AWS_SECRET_ACCESS_KEY="$MFA_SECRET" \
  aws sts get-session-token \
  --serial-number "$SERIAL" --token-code "$TOKEN" \
  --endpoint-url "$EP"
```

Expect a session with temporary credentials. `GetSessionToken` does not require an IAM `sts:GetSessionToken` permission after SigV4.

## Out of lab scope

- Full AssumeRoot parity with AWS Organizations / IAM Identity Center style flows (out of lab scope; lab STS covers the 11-action core)
- Rich DecodeAuthorizationMessage payloads generated from every deny path (out of lab scope)
- Production-grade GetDelegatedAccessToken and GetWebIdentityToken parity (out of lab scope)
