# EC2

**Status:** shipped (nested instances + UserData/IMDSv2 + VPC/SG/ENI metadata + VPC Flow)

Query-protocol instance control plane (`Action=RunInstances`, credential scope `ec2`) plus VPC/subnet/security-group/ENI **metadata** CRUD and JSON VPC Flow Logs under the same service. Instances are **nested Docker containers** on Internal network `noctaxris-ec2` inside Compose `noctaxris-engine` (TLS DinD). Not host VMs. No host `docker.sock`. Security group rules are persisted only; they are not enforced on the nested Docker network, and no host port publish / socat is used.

## Instance execution model

| EC2 state | Nested Docker |
|-----------|---------------|
| `pending` → `running` | Container create + start (`tail -f /dev/null` keep-alive); UserData once; IMDSv2 register |
| `running` → `stopping` → `stopped` | `docker stop` (container kept) |
| `stopped` → `pending` → `running` | `docker start` (or create if never started); UserData is **not** re-run on restart |
| → `shutting-down` → `terminated` | `docker rm -f` |

Without `NOCTAXRIS_DOCKER_HOST` / engine, `RunInstances` still returns instance IDs in **`pending`** (honest; no synthetic `running`). Soft-skip SDK checks wait for `running`. With `NOCTAXRIS_SSM_LOCAL_EXEC=1` and no engine, `StartInstances` sets state `running` without a container so local Run Command has a running target. Nothing boots.

`NOCTAXRIS_EC2_PORT_PUBLISH=1` plus `NOCTAXRIS_EC2_PORT_PUBLISH_PORTS` (comma-separated container ports) adds engine PortBindings on the nested instance. Default off. Those ports are not published on the host.

### AMI → Docker map

| AMI ID / alias | Docker image (allowlisted) |
|----------------|----------------------------|
| `ami-alpine` | `public.ecr.aws/docker/library/alpine:3.23` |
| `ami-amazonlinux2023` | `public.ecr.aws/amazonlinux/amazonlinux:2023` |
| `ami-ubuntu2204` | `public.ecr.aws/docker/library/ubuntu:22.04` |
| unknown AMI | default alpine pin above |

`DescribeImages` sets `imageOwnerId` to `137112412989` on every catalog image. That is the account AWS prints for Amazon-published images. `imageLocation` is that account, a slash, and the image name. `RunInstances` and `DescribeInstances` set reservation `ownerId` to the caller account.

### UserData

On first transition to `running` (container create), Noctaxris decodes base64 `UserData` when needed and runs the script once via nested `docker exec` (`sh`). Failures are logged; **`RunInstances` still succeeds** and the instance stays `running`. `DescribeInstances` XML omits the UserData body (store retains it for bootstrap). UserData is not re-executed on `StartInstances` after stop.

### Instance metadata (IMDSv2)

A DinD-only sidecar (`noctaxris-ec2-imds`) on Internal `noctaxris-ec2` serves metadata under `AWS_EC2_METADATA_SERVICE_ENDPOINT` (`http://169.254.169.254:9255`). ExtraHosts maps `169.254.169.254` to the sidecar IPv4 address. **No host port publish** (not Floci host `:9169`). Lookup is by the requesting container IP. Register and terminate remove that address's metadata file before a new document is written, so a failed register does not leave the previous instance's role.

IPv6 metadata is not served. `fd00:ec2::254` is not assigned on the IPv4 `noctaxris-ec2` bridge, and ExtraHosts does not route that address.

`PUT /latest/api/token` requires header `X-aws-ec2-metadata-token-ttl-seconds`. The value must be an integer from 1 through 21600. Missing or out of range is HTTP 400. The body is the token. Response header `X-aws-ec2-metadata-token-ttl-seconds` echoes the granted TTL. The token is bound to the source address that minted it. A token presented from another address, an unknown token, or an expired token is HTTP 401.

Every GET path below requires header `X-aws-ec2-metadata-token`. A missing token is HTTP 401.

| Path | Behavior |
|------|----------|
| `/latest/meta-data/instance-id` | Instance id |
| `/latest/meta-data/local-ipv4` | Nested `noctaxris-ec2` address (also written to store for ENI/NLB) |
| `/latest/meta-data/ami-id` | Launch ImageId |
| `/latest/meta-data/iam/security-credentials/` | Role name when `IamInstanceProfile` / `.Name` / `.Arn` was set at RunInstances (persisted for create-on-StartInstances) |
| `/latest/meta-data/iam/security-credentials/<role>` | JSON with `Code` `Success`, `Type` `AWS-HMAC`, `AccessKeyId`, `SecretAccessKey`, `Token`, `Expiration`, and `LastUpdated`. `RunInstances` mints that session for the role behind `IamInstanceProfile` after `iam:PassRole` for `ec2.amazonaws.com` succeeds. The sidecar does not mint keys. A missing profile, a profile that does not resolve, or a mint failure is HTTP 404. |

## Implemented

| Area | Actions |
|------|---------|
| Instances | `RunInstances`, `DescribeInstances`, `TerminateInstances`, `StopInstances`, `StartInstances` |
| Regions | `DescribeRegions` (enabled lab region `us-east-1`; Query `regionInfo` / `opt-in-not-required`) |
| Images | `DescribeImages` (lab catalog; optional `ImageId.N` filter). Catalog `imageOwnerId` is `137112412989`. Reservation `ownerId` is the caller account |
| Bootstrap | UserData exec once on create; IMDSv2 sidecar (DinD-internal, IPv4 only) |
| VPC / subnet | `CreateVpc`, `DeleteVpc`, `DescribeVpcs`; `CreateSubnet`, `DeleteSubnet`, `DescribeSubnets` (metadata: Ids, CidrBlock, State=`available`, AZ) |
| Security groups | `CreateSecurityGroup`, `DeleteSecurityGroup`, `DescribeSecurityGroups`, `AuthorizeSecurityGroupIngress` / `Egress`, `RevokeSecurityGroupIngress` / `Egress` (rules persisted; not enforced on DinD) |
| ENI | `DescribeNetworkInterfaces` (stored stubs + synthetic `eni-*` for instances with private IPs); `CreateNetworkInterface` stub for Terraform-shaped IDs |
| VPC Flow | See [vpcflow.md](vpcflow.md): `CreateFlowLogs` lite, lab `InjectFlowLogs` (opt-in) |

### Authz notes

Identity `EvaluateFull` on `ec2:RunInstances` / `DescribeInstances` / `DescribeRegions` / `DescribeImages` / `StopInstances` / `StartInstances` / `TerminateInstances` and the VPC / subnet / security-group / ENI actions listed above. Image pulls use the shared allowlist (`internal/compute/image_allow.go`); extend with `NOCTAXRIS_IMAGE_PULL_ALLOWLIST` when needed.

## How to verify / CLI smoke

Shared Compose and env setup: [index.md](index.md#shared-verification). Nested running state needs `noctaxris-engine`.

```bash
aws ec2 describe-regions --endpoint-url "$EP"
aws ec2 describe-images --image-ids ami-alpine --endpoint-url "$EP"
UD=$(echo '#!/bin/sh
touch /tmp/noctaxris-ud
' | base64 -w0)
aws ec2 run-instances \
  --image-id ami-alpine \
  --instance-type t3.micro \
  --count 1 \
  --user-data "$UD" \
  --iam-instance-profile Name=LabEC2Role \
  --endpoint-url "$EP"
IID=$(aws ec2 describe-instances --endpoint-url "$EP" \
  --query 'Reservations[0].Instances[0].InstanceId' --output text)
# From inside the nested instance. IPv6 fd00:ec2::254 is not served.
TOKEN=$(curl -sS -X PUT "$AWS_EC2_METADATA_SERVICE_ENDPOINT/latest/api/token" \
  -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")
curl -sS -H "X-aws-ec2-metadata-token: $TOKEN" \
  "$AWS_EC2_METADATA_SERVICE_ENDPOINT/latest/meta-data/instance-id"
aws ec2 stop-instances --instance-ids "$IID" --endpoint-url "$EP"
aws ec2 start-instances --instance-ids "$IID" --endpoint-url "$EP"
aws ec2 terminate-instances --instance-ids "$IID" --endpoint-url "$EP"

VPC=$(aws ec2 create-vpc --cidr-block 10.0.0.0/16 --endpoint-url "$EP" \
  --query 'Vpc.VpcId' --output text)
aws ec2 create-subnet --vpc-id "$VPC" --cidr-block 10.0.1.0/24 \
  --availability-zone us-east-1a --endpoint-url "$EP"
SG=$(aws ec2 create-security-group --group-name lab-web --description 'lab web' \
  --vpc-id "$VPC" --endpoint-url "$EP" --query 'GroupId' --output text)
aws ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp \
  --port 80 --cidr 0.0.0.0/0 --endpoint-url "$EP"
aws ec2 describe-security-groups --group-ids "$SG" --endpoint-url "$EP"
aws ec2 describe-network-interfaces --endpoint-url "$EP"
```

Unit tests cover UserData base64 decode, IMDSv2 token TTL and role credential JSON, IMDS endpoint/ExtraHosts (no host publish), pending-without-engine, DescribeImages catalog/filter, unknown-AMI alpine pin, stop/start/terminate state changes, private IP store updates, VPC/subnet/SG rule persistence, synthetic ENIs, CreateNetworkInterface stubs, and CreateFlowLogs still routing after RunInstances. Live DinD UserData/IMDS smoke soft-skips without `NOCTAXRIS_DOCKER_HOST`. SDK Run/Stop/Start/Terminate soft-skips when the API is down. Terraform omits `aws_instance` (provider waits for `running`; pending without DinD hangs); ASG path is `STACK=lab-parity-compute` (`TF_PARITY=1`).

## Not yet / deferred

- SSH key injection
- RebootInstances, host port publish / socat forwards
- Security group or ENI enforcement on nested Docker networking
- `DescribeImages` filters other than `ImageId` (owner, name)
- ASG DesiredCapacity → RunInstances reconcile (see [autoscaling.md](autoscaling.md))
