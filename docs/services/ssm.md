# SSM Parameter Store and Run Command

**Status:** shipped

Lab-complete Parameter Store core: String, StringList, and SecureString parameters, Put/Get/GetParameters/Delete/Describe, version history with labels (`LabelParameterVersion` / `GetParameterHistory`), KMS encryption for SecureString via KeyId or lab `alias/aws/ssm`, and identity-only authz.

Run Command: `SendCommand` / `GetCommandInvocation` / `ListCommandInvocations` for `AWS-RunShellScript` and stored Command documents against lab EC2 instances backed by nested DinD containers (`docker exec` via the compute client; no host `docker.sock`). `DescribeInstanceInformation` lists those instances.

## Implemented

| Area | Actions |
|------|---------|
| Parameters | `PutParameter`, `GetParameter`, `GetParameters`, `GetParametersByPath`, `DeleteParameter`, `DescribeParameters` |
| Version labels | `LabelParameterVersion`, `GetParameterHistory`; Get by `Name:version` / `Name:label` or `Version` / `Label` fields |
| Tags | `ListTagsForResource`, `AddTagsToResource`, `RemoveTagsFromResource` (Parameter resources) |
| Types | `String` / `StringList` (plaintext at rest; StringList Value is comma-separated), `SecureString` (sealed under KMS) |
| Hierarchy | `GetParametersByPath` with `Path`, optional `Recursive`, and `WithDecryption` |
| KMS | Optional `KeyId` on Put. Defaults to lab `alias/aws/ssm` (per-account CMK seeded on first use) |
| Describe filters | `ParameterFilters` with `Key=Name`, `Option=Equals` (exact name) or `BeginsWith` (optional; prefix), and `Values` |
| Documents | `CreateDocument`, `GetDocument`, `DescribeDocument`, `ListDocuments`, `DeleteDocument` (JSON Command documents) |
| Run Command | `SendCommand`, `GetCommandInvocation`, `ListCommandInvocations`, `DescribeInstanceInformation` |

Parameter metadata lives in SQLite. Each `PutParameter` (including overwrite) appends a version row. SecureString values are sealed under the resolved CMK. Names normalize with a leading `/` when omitted.

### Version labels

| Item | Behavior |
|------|----------|
| Attach | `LabelParameterVersion` with `Name`, `Labels`, optional `ParameterVersion` (defaults to latest) |
| Cap | Max 10 labels per version (`ParameterVersionLabelLimitExceeded`) |
| Move | Re-attaching an existing label moves it to the target version (AWS-like lite) |
| Invalid | Labels that fail AWS rules (leading digit, `aws`/`ssm` prefix, bad chars) return in `InvalidLabels` without failing the call |
| Resolve | `GetParameter` / `GetParameters` accept `name:version`, `name:label`, or request fields `Version` / `Label`; response includes `Selector` when used |
| History | `GetParameterHistory` lists versions oldest-first with `Labels` (and values when `WithDecryption` allows) |

### Documents

| Item | Behavior |
|------|----------|
| Create | JSON `Content` with a top-level `parameters` object (`type` `String` or `StringList`, `default` optional) and a `mainSteps` array. A step whose `action` or `type` is `aws:runShellScript` must include `inputs.runCommand` as an array of strings |
| Built-in | `AWS-RunShellScript` is always listed and can be fetched. It cannot be deleted or replaced. Its `runCommand` is `{{ commands }}`, filled from `Parameters.commands` |
| Store | One version (`1`) per account and region. `GetDocument` returns the stored JSON. `DescribeDocument` returns metadata without the body |

`runCommand` strings may contain `{{ParameterName}}` for a declared document parameter, plus `{{ssm:parameter-name}}` and `{{ssm-secure:parameter-name}}`. Document parameters are filled at `SendCommand` from `Parameters`, or from the document `default` when the caller omits the name. A missing required parameter is `ValidationException` and does not run. A `String` value is inserted literally. A `StringList` that is the whole line becomes one line per value. A `StringList` inside a longer line is comma-joined. Parameter Store references are resolved after that, at invocation, not at create.

### Run Command

| Item | Behavior |
|------|----------|
| Documents | `AWS-RunShellScript`, or a stored Command document name. A missing name is `InvalidDocument` |
| Built-in parameters | `Parameters.commands` replaces `{{ commands }}` in `AWS-RunShellScript`, then the lines run as `sh -c` |
| Custom steps | `inputs.runCommand` strings from each `aws:runShellScript` step, in order, after document-parameter substitution, then the same `sh -c` |
| Document parameters | `{{Name}}` and `{{ Name }}` use the `SendCommand` `Parameters` entry, or the document default. Unknown names and a missing required name are `ValidationException` before any execution. Inserted text is not scanned again and is not written to logs |
| Substitution | `{{ssm:name}}` and `{{ssm-secure:name}}` are replaced literally from Parameter Store as the caller (`ssm:GetParameter`, plus `kms:Decrypt` when the parameter is a SecureString). A missing parameter, a GetParameter deny, or a decrypt deny fails that invocation and does not exec. Values are not written to logs |
| Targets | Each `InstanceId` is checked against the caller's identity policy for `ssm:SendCommand` on the instance ARN and again on the document ARN. Both checks use the instance's tags as `ssm:resourceTag/<key>` and `aws:ResourceTag/<key>`. A tag lookup error fails the call closed. If every target is denied, the call is `AccessDenied`. If some are denied, those invocations are `Failed` and are not executed. An identity Deny on a built-in document stays effective when the caller is allowed on the instance |
| Stopped | An instance whose state is `stopped` is not executed. The invocation is `Cancelled` with a status detail that names the state. The exec path still refuses any state other than `running` |
| Executor | Resolve instance `ContainerID`; nested DinD `Exec`. Docker's multiplexed stream is split into stdout and stderr (`stdcopy`). `StandardOutputContent` and `StandardErrorContent` store those fields (truncated). If a caller only fills stdout, stderr stays empty. `TimeoutSeconds` minimum 30, default 3600. `NOCTAXRIS_SSM_LOCAL_EXEC=1` runs the same script as local `sh -c` when the instance has no container. The child environment is only `PATH` and a temporary `HOME`. The script runs as the server user. Default off |
| Instance list | `DescribeInstanceInformation` lists EC2 instances in the region: `PingStatus` `Online` when state is `running`, otherwise `Inactive`; `AgentVersion` `3.3.2299.0`; `PlatformType` `Linux`; `ComputerName`, `IPAddress`, and `Tags` |
| Status | Invocation `Pending` → `InProgress` → `Success` / `Failed` / `TimedOut` / `Cancelled`; parent command counts refresh when invocations finish |
| Authz | Identity `EvaluateFull` on the document, Run Command, and `ssm:DescribeInstanceInformation` actions |

Instances without a running nested container fail the invocation (no SSM agent queue). Tag an instance with `tag:TagResources` on the EC2 instance ARN when a policy uses `ssm:resourceTag`.

### Authz notes

SSM uses identity `EvaluateFull` on parameter ARNs (or `*` for `DescribeParameters`, `ListDocuments`, and `DescribeInstanceInformation`). `SendCommand` is evaluated per instance ARN with that instance's tags in `ssm:resourceTag` and `aws:ResourceTag`. Document APIs use the document ARN. There is no parameter resource policy path. Org SCP/RCP filters apply. Permissions boundary and session intersect on the identity path.

SecureString paths also call `EvaluateKMS` on the parameter CMK: `kms:Encrypt` on `PutParameter`, and `kms:Decrypt` on decrypted `GetParameter` / `GetParameters` / `GetParametersByPath` (`WithDecryption=true`). Seal/unseal and KMS authz bind EncryptionContext `PARAMETER_ARN` (parameter ARN). String parameters stay identity-only. An `ssm:GetParameter` Allow alone cannot decrypt a SecureString when KMS denies.

Cross-account parameter access beyond same-account lab paths is out of lab scope.

## How to verify / CLI smoke

Shared Compose and env setup: [index.md](index.md#shared-verification).

```bash
PARAM="/noctaxris-lab-$RANDOM"
aws ssm put-parameter \
  --name "$PARAM" \
  --value hello-ssm \
  --type String \
  --endpoint-url "$EP"

aws ssm get-parameter \
  --name "$PARAM" \
  --endpoint-url "$EP"
```

StringList (comma-separated Value):

```bash
LIST="/noctaxris-list-$RANDOM"
aws ssm put-parameter \
  --name "$LIST" \
  --value 'Monday,Wednesday,Friday' \
  --type StringList \
  --endpoint-url "$EP"

aws ssm get-parameter \
  --name "$LIST" \
  --endpoint-url "$EP"
```

SecureString with default KMS alias:

```bash
SECURE="/noctaxris-secure-$RANDOM"
aws ssm put-parameter \
  --name "$SECURE" \
  --value secret-value \
  --type SecureString \
  --endpoint-url "$EP"

aws ssm get-parameter \
  --name "$SECURE" \
  --with-decryption \
  --endpoint-url "$EP"
```

Batch get, describe, delete:

```bash
aws ssm get-parameters \
  --names "$PARAM" "$SECURE" \
  --with-decryption \
  --endpoint-url "$EP"

aws ssm get-parameters-by-path \
  --path "/noctaxris" \
  --recursive \
  --with-decryption \
  --endpoint-url "$EP"

aws ssm describe-parameters \
  --parameter-filters "Key=Name,Option=BeginsWith,Values=/noctaxris" \
  --endpoint-url "$EP"

aws ssm describe-parameters \
  --parameter-filters "Key=Name,Option=Equals,Values=$PARAM" \
  --endpoint-url "$EP"

aws ssm delete-parameter --name "$PARAM" --endpoint-url "$EP"
aws ssm delete-parameter --name "$SECURE" --endpoint-url "$EP"
```

Version labels and history:

```bash
LABEL="/noctaxris-label-$RANDOM"
aws ssm put-parameter \
  --name "$LABEL" \
  --value ami-v1 \
  --type String \
  --endpoint-url "$EP"

aws ssm put-parameter \
  --name "$LABEL" \
  --value ami-v2 \
  --type String \
  --overwrite \
  --endpoint-url "$EP"

aws ssm label-parameter-version \
  --name "$LABEL" \
  --parameter-version 1 \
  --labels Test \
  --endpoint-url "$EP"

aws ssm label-parameter-version \
  --name "$LABEL" \
  --labels Production \
  --endpoint-url "$EP"

aws ssm get-parameter \
  --name "$LABEL:Production" \
  --endpoint-url "$EP"

aws ssm get-parameter-history \
  --name "$LABEL" \
  --endpoint-url "$EP"

aws ssm delete-parameter --name "$LABEL" --endpoint-url "$EP"
```

Run Command (requires a running lab EC2 instance with a nested container):

```bash
IID=$(aws ec2 describe-instances --endpoint-url "$EP" \
  --query 'Reservations[0].Instances[0].InstanceId' --output text)

CMD=$(aws ssm send-command \
  --document-name "AWS-RunShellScript" \
  --instance-ids "$IID" \
  --parameters 'commands=["echo hello-ssm"]' \
  --timeout-seconds 60 \
  --endpoint-url "$EP" \
  --query 'Command.CommandId' --output text)

aws ssm get-command-invocation \
  --command-id "$CMD" \
  --instance-id "$IID" \
  --endpoint-url "$EP"

aws ssm describe-instance-information --endpoint-url "$EP"
```

Custom Command document (`{{ssm:name}}` is read from Parameter Store when the command runs):

```bash
aws ssm put-parameter \
  --name /noctaxris-msg \
  --value hello-doc \
  --type String \
  --endpoint-url "$EP"

aws ssm create-document \
  --name RunEcho \
  --content '{"parameters":{"msg":{"type":"String"}},"mainSteps":[{"action":"aws:runShellScript","inputs":{"runCommand":["echo {{ssm:/noctaxris-msg}}"]}}]}' \
  --document-type Command \
  --endpoint-url "$EP"

aws ssm send-command \
  --document-name RunEcho \
  --instance-ids "$IID" \
  --timeout-seconds 60 \
  --endpoint-url "$EP"
```

## Deferred depth

- PowerShell and step types other than `aws:runShellScript`
- Document versions after `1`, YAML content, and sharing documents across accounts
- SSM agent message queue / ec2messages path for instances without nested containers
- `ListCommands`, `CancelCommand`, Output S3, CloudWatch Logs delivery
- WorkingDirectory and other RunShellScript parameters beyond `commands`

## Out of lab scope

- Full SSM SAR beyond the lab set (parameter policies, UnlabelParameterVersion, sessions, automation, associations, OpsCenter, full pagination parity)
- Cross-account parameter access beyond same-account lab paths (out of lab scope)
- True AWS-owned `alias/aws/ssm` key (out of lab scope; lab convenience alias is a per-account CMK approximation)
