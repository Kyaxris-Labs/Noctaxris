# KMS

**Status:** shipped

Lab-complete customer-managed keys: sealed CMK material, key policies with explicit allow, Encrypt/Decrypt/GenerateDataKey*, ReEncrypt, RSA_2048 Sign/Verify/GetPublicKey, grants, aliases (including lab `alias/aws/s3`, `alias/aws/dynamodb`, `alias/aws/sqs`), deletion lifecycle with post-DeletionDate purge, and key-material rotation (not flags only).

## Implemented

| Area | Actions |
|------|---------|
| Keys | `CreateKey`, `DescribeKey`, `ListKeys`, `EnableKey`, `DisableKey` |
| Lifecycle | `ScheduleKeyDeletion`, `CancelKeyDeletion` (`PendingDeletion` state. Cancel sets `Disabled`, matching AWS. On-read sweeper hard-deletes keys after `DeletionDate`, including aliases and grants) |
| Rotation | `EnableKeyRotation`, `DisableKeyRotation`, `GetKeyRotationStatus` (enable rotates sealed material immediately. Prior generations remain for Decrypt. Lab auto-rotate after `rotation_period_days`, default 365). Symmetric `ENCRYPT_DECRYPT` only |
| Key policy | `GetKeyPolicy`, `PutKeyPolicy` |
| Cryptographic | `Encrypt`, `Decrypt`, `GenerateDataKey`, `GenerateDataKeyWithoutPlaintext`, `ReEncrypt` (optional `EncryptionContext` bound as GCM AAD; decrypt/re-encrypt must supply the same map) |
| Asymmetric | `Sign`, `Verify`, `GetPublicKey` for `KeySpec`/`CustomerMasterKeySpec` `RSA_2048` with `KeyUsage` `SIGN_VERIFY` (PKCS8 private material sealed at rest). Primary algorithm `RSASSA_PSS_SHA_256`; also accepts `RSASSA_PKCS1_V1_5_SHA_256`. `GetPublicKey` returns PEM-encoded SPKI (base64). Symmetric keys reject Sign/Verify with `InvalidKeyUsageException` |
| Grants | `CreateGrant` (optional `Constraints.EncryptionContextEquals` / `EncryptionContextSubset`), `ListGrants`, `RetireGrant`, `RevokeGrant` (`KeyId` + `GrantId`) |
| Aliases | `CreateAlias`, `ListAliases`, `DeleteAlias`, `UpdateAlias` |
| Tags | `ListResourceTags`, `TagResource`, `UntagResource`; `CreateKey` accepts `Tags` |
| Lab convenience aliases | Per-account `alias/aws/s3`, `alias/aws/dynamodb`, `alias/aws/sqs` (lab CMK approximations, not AWS-owned keys) |

CreateKey seeds a default key policy that allows the account root (and the IAM user creator when applicable). CMK material is sealed at rest under the data volume. Lab convenience aliases are created on first use per account. Omitting `KeyUsage` with `KeySpec`/`CustomerMasterKeySpec` `RSA_2048` creates a `SIGN_VERIFY` key.

### Authz notes

KMS uses `EvaluateKMS`: for key-scoped operations, identity Allow alone is not enough. The key policy (or a matching grant) must explicitly allow the principal and action. Key policy statements must name a `Principal` on put (`PutKeyPolicy` rejects Principal-less documents) and at eval missing Principal matches none. Org SCP/RCP filters apply on the data-plane path. CreateKey is identity-evaluated (no key yet). Cross-service seals (Secrets Manager, SSM SecureString, DynamoDB SSE, S3 SSE-KMS) pass AWS-shaped EncryptionContext maps into EvaluateKMS and ciphertext AAD; see those service pages for the keys.

When the authorized resource is a KMS key ARN, `kms:ResourceAliases` is that key's alias names (`alias/<name>`), loaded from the alias table. The value is a list. A key with no aliases still sets an empty list, so `ForAnyValue` does not match. A policy that does not mention `kms:ResourceAliases` is unchanged.

A key-scoped API authorizes before it reports whether a key exists. When `KeyId`, `TargetKeyId`, or a `ReEncrypt` endpoint does not resolve, the caller is authorized against the ARN it named (key ARN, alias ARN, or a key ARN built from the bare id) and then receives one answer: `AccessDeniedException` when not allowed, `NotFoundException` when allowed. An unprivileged caller cannot tell a missing key from a denied key.

Bare key ids resolve across accounts because a key policy can grant cross-account use. The handler authorizes against the key ARN and that key's policy before encrypt, decrypt, or any other crypto work, so a foreign key id alone grants nothing.

`CreateAlias` and `UpdateAlias` require the target key to belong to the alias owner's account. Pointing an alias at another account's CMK is rejected.

`RetireGrant` resolves the grant to its owning CMK and evaluates that key's policy. `KeyId` is optional for that reason: the grant already names its key, so the key policy still applies when `KeyId` is absent. A supplied `KeyId` that resolves to a different CMK leaves the grant in place. An omitted `RetiringPrincipal` is the caller who created the grant. That retiring principal can retire it. The grantee can retire it when the operations include `RetireGrant`.

`CreateKey` and the other account-level KMS calls apply an identity `Deny` before the root Allow short-circuit.

`Decrypt` may omit `KeyId`. The ciphertext carries the key id, and the response names the key that opened it. A caller who is allowed to decrypt and names a different key receives `IncorrectKeyException`. A caller who is denied `Decrypt` receives `AccessDeniedException` before that comparison. A mismatched `EncryptionContext` on the matching key remains `InvalidCiphertextException`.

When `EncryptionContext` is present, request condition keys include `kms:EncryptionContext:<key>` for each pair and `kms:EncryptionContextKeys` (sorted, comma-joined). Ciphertext integrity binds the same map as AES-GCM AAD: a mismatched or omitted context fails decrypt with `InvalidCiphertextException`. Grants with EncryptionContext constraints match only when the request context satisfies Equals (exact map) or Subset (contains all pairs). `RevokeGrant` requires `KeyId` and removes the grant only on that CMK.

Cross-account Encrypt and similar crypto APIs use a full key ARN. Both the caller identity policy and the trusting account key policy must Allow.

## How to verify / CLI smoke

Shared Compose and env setup: [index.md](index.md#shared-verification).

```bash
KEY_JSON=$(aws kms create-key --endpoint-url "$EP" --output json)
KEY_ID=$(echo "$KEY_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["KeyMetadata"]["KeyId"])')

aws kms encrypt --key-id "$KEY_ID" --plaintext "$(echo -n hello | base64)" --endpoint-url "$EP"
aws kms generate-data-key --key-id "$KEY_ID" --key-spec AES_256 --endpoint-url "$EP"
aws kms create-alias --alias-name alias/lab --target-key-id "$KEY_ID" --endpoint-url "$EP"
```

Asymmetric Sign / Verify / GetPublicKey:

```bash
ASYM=$(aws kms create-key --key-spec RSA_2048 --key-usage SIGN_VERIFY --endpoint-url "$EP" --output json)
ASYM_ID=$(echo "$ASYM" | python3 -c 'import sys,json; print(json.load(sys.stdin)["KeyMetadata"]["KeyId"])')
MSG=$(echo -n hello-sign | base64)
SIG=$(aws kms sign --key-id "$ASYM_ID" --message "$MSG" --message-type RAW \
  --signing-algorithm RSASSA_PSS_SHA_256 --endpoint-url "$EP" --query Signature --output text)
aws kms verify --key-id "$ASYM_ID" --message "$MSG" --message-type RAW \
  --signature "$SIG" --signing-algorithm RSASSA_PSS_SHA_256 --endpoint-url "$EP"
aws kms get-public-key --key-id "$ASYM_ID" --endpoint-url "$EP"
```

Deletion lifecycle and rotation flags:

```bash
KEY_ID=$(aws kms create-key --endpoint-url "$EP" --query KeyMetadata.KeyId --output text)
aws kms schedule-key-deletion --key-id "$KEY_ID" --pending-window-in-days 7 --endpoint-url "$EP"
aws kms cancel-key-deletion --key-id "$KEY_ID" --endpoint-url "$EP"
# Cancel leaves the key Disabled (AWS-shaped). Enable before crypto use.
aws kms enable-key --key-id "$KEY_ID" --endpoint-url "$EP"
aws kms enable-key-rotation --key-id "$KEY_ID" --endpoint-url "$EP"
aws kms get-key-rotation-status --key-id "$KEY_ID" --endpoint-url "$EP"
```

Two-account cross-account Encrypt (member account B owns the key, member account A user encrypts via dual eval):

```bash
KEY_ARN=$(aws kms create-key --endpoint-url "$EP" --profile account-b --query KeyMetadata.Arn --output text)
aws kms put-key-policy --key-id "$KEY_ARN" --policy-name default --endpoint-url "$EP" --profile account-b \
  --policy '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::ACCOUNT_A:user/crypto"},"Action":"kms:Encrypt","Resource":"*"}]}'
aws kms encrypt --key-id "$KEY_ARN" --plaintext "$(echo -n hello-xa | base64)" \
  --endpoint-url "$EP" --profile account-a
```

## Out of lab scope

- Full KMS SAR beyond the lab set (MAC, HMAC key specs, ECC/SM2, asymmetric ENCRYPT_DECRYPT, ImportKeyMaterial, custom key stores, multi-Region replica keys, full pagination parity, `RotateKeyOnDemand` API shape) (out of lab scope; symmetric CMK lab core and RSA_2048 Sign/Verify are shipped, including tags)
- Grant `Constraints` / distinct `GrantToken` / `GrantTokens` on crypto APIs (out of lab scope)
- Cross-account grant flows beyond key policy dual eval (out of lab scope)
- True AWS-owned managed key types beyond the lab convenience aliases above (out of lab scope)
- AWS-faithful annual rotation calendar and multi-Region material replication (out of lab scope)
- AWS GetPublicKey DER-only SPKI blob shape (lab returns PEM-encoded SPKI as the PublicKey blob)
