# IAM

**Status:** shipped

Lab IAM control plane for users, roles, managed and inline policies, access keys, groups, permissions boundaries, instance profiles, OIDC and SAML IdP CRUD, and virtual MFA.

## Implemented

| Area | Actions |
|------|---------|
| Users | `CreateUser`, `GetUser`, `ListUsers`, `DeleteUser`, `TagUser`, `UntagUser`, `ListUserTags` |
| Access keys | `CreateAccessKey`, `DeleteAccessKey`, `ListAccessKeys`, `UpdateAccessKey`, `GetAccessKeyLastUsed` (AKIA* last-used service/region/time; updated on successful SigV4 calls). Long-lived ids are 20-character uppercase hex (`AKIA` + 16). Temporary STS ids use the same mint with prefix `ASIA`. |
| Account summary | `GetAccountSummary` (Query `SummaryMap` with live entity counts and lab quotas) |
| Credential report | `GenerateCredentialReport` (lab CSV, state COMPLETE), `GetCredentialReport` (fail closed until Generate) |
| Managed policies | `CreatePolicy`, `GetPolicy`, `ListPolicies`, `DeletePolicy`, `CreatePolicyVersion`, `GetPolicyVersion`, `ListPolicyVersions`, `DeletePolicyVersion`, `SetDefaultPolicyVersion` (max five versions; default document feeds Evaluate) |
| Attachments | `AttachUserPolicy`, `DetachUserPolicy`, `AttachRolePolicy`, `DetachRolePolicy`, `ListAttachedUserPolicies`, `ListAttachedRolePolicies` |
| Inline user | `PutUserPolicy`, `GetUserPolicy`, `DeleteUserPolicy`, `ListUserPolicies` |
| Inline role | `PutRolePolicy`, `GetRolePolicy`, `DeleteRolePolicy`, `ListRolePolicies` |
| Roles | `CreateRole` (optional `MaxSessionDuration`), `GetRole`, `ListRoles`, `DeleteRole`, `UpdateAssumeRolePolicy` |
| Groups | `CreateGroup`, `DeleteGroup`, `GetGroup`, `ListGroups`, `AddUserToGroup`, `RemoveUserFromGroup` |
| Group policies | `AttachGroupPolicy`, `DetachGroupPolicy`, `ListAttachedGroupPolicies`, `PutGroupPolicy`, `GetGroupPolicy`, `DeleteGroupPolicy`, `ListGroupPolicies` |
| Boundaries | `PutUserPermissionsBoundary`, `DeleteUserPermissionsBoundary`, `PutRolePermissionsBoundary`, `DeleteRolePermissionsBoundary`. `GetUser` / `GetRole` embed `PermissionsBoundary` and `CreateDate`. Lab-only: `GetUserPermissionsBoundary` / `GetRolePermissionsBoundary` |
| Instance profiles | `CreateInstanceProfile`, `DeleteInstanceProfile`, `GetInstanceProfile`, `AddRoleToInstanceProfile`, `RemoveRoleFromInstanceProfile`, `ListInstanceProfiles`, `ListInstanceProfilesForRole`. Role members include `Arn` and `RoleId` |
| OIDC IdP | `CreateOpenIDConnectProvider`, `DeleteOpenIDConnectProvider`, `ListOpenIDConnectProviders`, `GetOpenIDConnectProvider` |
| SAML IdP | `CreateSAMLProvider`, `DeleteSAMLProvider`, `ListSAMLProviders`, `GetSAMLProvider` |
| Virtual MFA | `CreateVirtualMFADevice`, `EnableMFADevice`, `ListMFADevices`, `DeactivateMFADevice` |

`TagUser`, `UntagUser`, and `ListUserTags` authorize against the user ARN. A user holds at most 50 tags. Keys are at most 128 characters, values at most 256, and a key that starts with `aws:` is rejected. `GetUser` does not return tags. Removing a key that is not present succeeds.

Group-attached and inline policies feed identity documents for authorization. Access-key secrets are sealed at rest. CreateAccessKey allows two keys per IAM user. Active and Inactive both count. A third key returns HTTP 409 `LimitExceeded` and is not stored. DeleteAccessKey frees a slot. Account root keys are outside this quota.

### Authz notes

IAM APIs authorize through `EvaluateFull`: identity policies (including group docs), optional permissions boundary, session policies, SCP, and RCP. Boundaries intersect with identity. SCPs and RCPs never grant on their own. Management account is exempt from SCP. Root skips the boundary intersection. Assumed-role sessions resolve identity documents from the IAM role ARN (attachments and inline role policies), not the STS session ARN.

List APIs authorize against type wildcards (`arn:aws:iam::ACCOUNT:user/*`, `role/*`, `group/*`, `policy/*`, `instance-profile/*`, IdP wildcards). `GetAccountSummary`, `GenerateCredentialReport`, and `GetCredentialReport` have no resource type, so the request resource is `*`. A statement whose Resource is only `arn:aws:iam::ACCOUNT:root` does not match those APIs. Named mutation APIs still bind the specific user/role/group/policy ARN from the request.

`GetPolicy`, `GetPolicyVersion`, and `ListPolicyVersions` deny a policy ARN whose account is a stored account other than the caller (`AccessDenied`, `Policy is in another account`). The document is not returned. The account `aws` is still loaded. An ARN whose account is not in the store continues, and a missing policy is `NoSuchEntity`. `DeletePolicy`, `CreatePolicyVersion`, `DeletePolicyVersion`, and `SetDefaultPolicyVersion` use that same account check before any write. `GetOpenIDConnectProvider`, `DeleteOpenIDConnectProvider`, `GetSAMLProvider`, and `DeleteSAMLProvider` deny an ARN in another stored account (`Provider is in another account`) before the provider is loaded or removed. A missing policy, including an AWS-managed ARN that is not in the store, is still `NoSuchEntity`. A standalone account's seeded key is an IAM user key (`is_root` false) with inline `AdministratorAccess`, not an account root. See [configuration](../configuration.md).

`AddRoleToInstanceProfile` also requires `iam:PassRole` on the role ARN. Attaching a role to an instance profile hands that role to EC2, so the role is authorized separately from `iam:AddRoleToInstanceProfile` on the profile. A caller without `iam:PassRole` on the role receives `AccessDenied`.

`UpdateAssumeRolePolicy` reports a trust document that fails validation as `MalformedPolicyDocument` (HTTP 400). `NoSuchEntity` is reserved for a role row that does not exist.

`TagUser`, `UntagUser`, and `ListUserTags` require `UserName` and validate it before authorization, so a request without it is a `ValidationError` and never authorizes against a wildcard resource.

On dataplane resource policies (S3, SQS, SNS, Lambda, Secrets Manager), Principal `arn:aws:iam::ACCOUNT:root` or the 12-digit account id names the account root principal, not every IAM user or role in that account, and not anonymous. Same-account identity-or-resource Allow therefore needs a named user/role/session ARN or `"*"` / `{"AWS":"*"}`. Role trust and KMS key policies still treat account `:root` as delegation to that account (AND with identity). Resource-policy-only Allow still applies session and permissions-boundary explicit Deny.

`NotAction`, `NotResource`, and `NotPrincipal` match. A statement that sets both `Action` and `NotAction`, both resource elements, or both principal elements matches nothing. `Principal.Federated` `"*"` matches a federated caller. Session policy documents intersect, and each one must Allow. `AttachUserPolicy`, `AttachRolePolicy`, `AttachGroupPolicy`, and the permissions-boundary puts accept a managed policy in the caller account or account `aws`. `EnableMFADevice` and `DeactivateMFADevice` authorize the user ARN before the MFA serial is loaded.

Condition-key catalogs for lab IAM (plus global keys) are loaded from the service catalog. Request context populates username, userid, PrincipalType, SecureTransport, and clock keys; see [index.md](index.md#cross-cutting) for the operator matrix. PassRole trust evaluation sets `aws:SourceAccount` and `aws:SourceArn` from the resource being configured on Lambda, EventBridge `PutTargets`, ECS task-definition, Scheduler `CreateSchedule`/`UpdateSchedule`, Pipes `CreatePipe`, Secrets Manager Lambda `RotateSecret`, API Gateway HTTP `CredentialsArn` / `AuthorizerCredentialsArn`, and Cognito user-pool trigger RoleArn (pool ARN). `CreateRole` accepts `MaxSessionDuration` (default 3600). OIDC providers persist the full `ClientIDList` and thumbprint list.

## How to verify / CLI smoke

Shared Compose and env setup: [index.md](index.md#shared-verification).

```bash
aws iam create-user --user-name labuser --endpoint-url "$EP"
aws iam create-access-key --user-name labuser --endpoint-url "$EP"

TRUST='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000001:root"},"Action":"sts:AssumeRole"}]}'
aws iam create-role --role-name LabRole --assume-role-policy-document "$TRUST" --endpoint-url "$EP"

aws iam get-access-key-last-used --access-key-id "$ACCESS_KEY_ID" --endpoint-url "$EP"
aws iam get-account-summary --endpoint-url "$EP"
aws iam generate-credential-report --endpoint-url "$EP"
aws iam get-credential-report --endpoint-url "$EP"
```

Groups inherit attached and inline policies. Permissions boundaries intersect with identity policies in `EvaluateFull`.

```bash
aws iam create-group --group-name Admins --endpoint-url "$EP"
aws iam create-user --user-name alice --endpoint-url "$EP"
aws iam add-user-to-group --group-name Admins --user-name alice --endpoint-url "$EP"

LIST_DOC='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:ListUsers","Resource":"*"}]}'
aws iam create-policy --policy-name GroupListUsers --policy-document "$LIST_DOC" --endpoint-url "$EP"
POLICY_ARN=$(aws iam list-policies --scope Local --query "Policies[?PolicyName=='GroupListUsers'].Arn" --output text --endpoint-url "$EP")
aws iam attach-group-policy --group-name Admins --policy-arn "$POLICY_ARN" --endpoint-url "$EP"
```

Managed policy versioning (lab subset; `SetAsDefault` updates the operative document for attached principals):

```bash
ADMIN_DOC='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'
aws iam create-policy-version \
  --policy-arn "$POLICY_ARN" \
  --policy-document "$ADMIN_DOC" \
  --set-as-default \
  --endpoint-url "$EP"
aws iam list-policy-versions --policy-arn "$POLICY_ARN" --endpoint-url "$EP"
```

Boundary deny: identity allows `ListUsers` but the boundary allows only `GetUser`.

```bash
aws iam create-user --user-name bounded --endpoint-url "$EP"
BOUNDED_KEYS=$(aws iam create-access-key --user-name bounded --endpoint-url "$EP" --output json)
BOUNDED_AKID=$(echo "$BOUNDED_KEYS" | python3 -c 'import sys,json; print(json.load(sys.stdin)["AccessKey"]["AccessKeyId"])')
BOUNDED_SECRET=$(echo "$BOUNDED_KEYS" | python3 -c 'import sys,json; print(json.load(sys.stdin)["AccessKey"]["SecretAccessKey"])')

BOUND_DOC='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:GetUser","Resource":"*"}]}'
aws iam create-policy --policy-name UserBoundary --policy-document "$BOUND_DOC" --endpoint-url "$EP"
BOUND_ARN=$(aws iam list-policies --scope Local --query "Policies[?PolicyName=='UserBoundary'].Arn" --output text --endpoint-url "$EP")
aws iam put-user-permissions-boundary --user-name bounded --permissions-boundary "$BOUND_ARN" --endpoint-url "$EP"
aws iam attach-user-policy --user-name bounded --policy-arn "$POLICY_ARN" --endpoint-url "$EP"

AWS_ACCESS_KEY_ID="$BOUNDED_AKID" AWS_SECRET_ACCESS_KEY="$BOUNDED_SECRET" \
  aws iam list-users --endpoint-url "$EP"
```

Expect `AccessDenied` for the last command.

Virtual MFA device setup (lab token used by STS `GetSessionToken`): after `CreateVirtualMFADevice`, `Base32StringSeed` is hex-encoded seed bytes. Token is the first 6 hex chars of `sha256(seed + ":" + unixMinute)` (see `internal/kernel/sts/mfa.go`). `EnableMFADevice` requires `AuthenticationCode1` and `AuthenticationCode2` as consecutive lab tokens (current and next minute). Full MFA session smoke is on [sts.md](sts.md).

```bash
aws iam create-user --user-name mfa-user --endpoint-url "$EP"
MFA_JSON=$(aws iam create-virtual-mfa-device --endpoint-url "$EP" --output json)
SERIAL=$(echo "$MFA_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["VirtualMFADevice"]["SerialNumber"])')
SEED_HEX=$(echo "$MFA_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["VirtualMFADevice"]["Base32StringSeed"])')
CODES=$(SEED_HEX="$SEED_HEX" python3 - <<'PY'
import hashlib, time, os, binascii
seed = binascii.unhexlify(os.environ["SEED_HEX"])
m = int(time.time()) // 60
def code(minute):
    return hashlib.sha256(seed + (":%d" % minute).encode("ascii")).hexdigest()[:6]
print(code(m), code(m + 1))
PY
)
CODE1=$(echo "$CODES" | awk '{print $1}')
CODE2=$(echo "$CODES" | awk '{print $2}')
aws iam enable-mfa-device \
  --user-name mfa-user \
  --serial-number "$SERIAL" \
  --authentication-code1 "$CODE1" \
  --authentication-code2 "$CODE2" \
  --endpoint-url "$EP"
```

## Out of lab scope

- Service-linked roles (out of lab scope)
- Full IAM pagination, tagging, and API parity beyond the lab subset (out of lab scope)
- IgnoreCase string operators; Binary*; PrincipalTag / RequestTag population on tagging APIs (out of lab scope; see [index.md](index.md) condition-key notes)
