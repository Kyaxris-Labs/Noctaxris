# Cognito Identity Pools

**Status:** shipped (lab core)

Identity pool create, describe, list, and delete. Role assignment for authenticated and unauthenticated identities. `GetId` and `GetCredentialsForIdentity` are unsigned and mint a temporary role session only when that pool's configuration allows it.

## Implemented

| Area | Actions |
|------|---------|
| Pools | `CreateIdentityPool`, `DescribeIdentityPool`, `ListIdentityPools`, `DeleteIdentityPool` |
| Roles | `SetIdentityPoolRoles`, `GetIdentityPoolRoles`. `CreateIdentityPool` also accepts a `Roles` map with `authenticated` and `unauthenticated` role ARNs |
| Identities | `GetId`, `GetCredentialsForIdentity` (no SigV4) |

`AllowUnauthenticatedIdentities` defaults to false when omitted.

### Authz notes

Management calls require SigV4 for service `cognito-identity` and identity `EvaluateFull` on `cognito-identity:*`. Setting a role ARN also requires `iam:PassRole` and a trust policy that Allows `sts:AssumeRole` for `cognito-identity.amazonaws.com`.

`GetId` without `Logins` returns an identity id only when unauthenticated identities are enabled. Otherwise the call is `NotAuthorizedException`.

`GetCredentialsForIdentity` without `Logins` stores a temporary key only when that same pool allows unauthenticated identities and has an unauthenticated role. Otherwise it is `InvalidIdentityPoolConfigurationException` and no key is stored.

`Logins` accepts one key, the Cognito user-pool issuer (`http://127.0.0.1:4566/cognito-idp/<region>/<userPoolId>`), and one ID token. The token is checked with the in-process JWKS for that user pool. Unknown provider keys, a bad signature, an access token, a client id mismatch, or a token from a different user pool are `NotAuthorizedException`. A valid token binds the identity id to the token `sub` and mints the authenticated role on that identity's pool. A missing authenticated role is `InvalidIdentityPoolConfigurationException`.

A linked user-pool provider with no `ClientId` accepts no audience. The audience check matches only a stored client id, so a provider link that omits `ClientId` fails closed instead of accepting a token minted for another app client. Set `ClientId` on the provider to accept that client's tokens.

Minted keys use the `ASIA` prefix. `GetCallerIdentity` for that key is an assumed-role session for the identity pool role.

`GetCredentialsForIdentity` reloads the role trust before it stores a key. The trust must Allow `cognito-identity.amazonaws.com` with `cognito-identity.amazonaws.com:aud` equal to the identity pool id, `cognito-identity.amazonaws.com:amr` equal to `authenticated` or `unauthenticated`, and `aws:SourceAccount` equal to the pool account.

## How to verify / CLI smoke

Shared Compose and env setup: [index.md](index.md#shared-verification).

```bash
aws cognito-identity create-identity-pool --identity-pool-name desk --allow-unauthenticated-identities --endpoint-url "$EP"
aws cognito-identity get-id --identity-pool-id "$POOL_ID" --endpoint-url "$EP" --no-sign-request
```

`--no-sign-request` applies to `get-id` and `get-credentials-for-identity` only. Pool and role calls stay signed.

Live Compose smoke skipped when Docker is unavailable.

## Not yet / deferred

- Developer providers, SAML, OIDC providers other than the local Cognito user pool, and role mappings
- `GetOpenIdToken`, `GetCredentialsForIdentity` custom role ARN, and identity linking across logins
- Classic flow and identity dataset sync
