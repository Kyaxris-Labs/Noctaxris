# ECS

**Status:** shipped

Lab-complete ECS core: task definitions (with required task and execution roles), RunTask on nested DinD, task list/describe/stop, and default cluster metadata. JSON protocol via `X-Amz-Target: AmazonECS*` or service `ecs` with JSON body. Platform is nested Docker inside `noctaxris-engine`, not Fargate or EC2 capacity providers.

## Implemented

| Area | Actions |
|------|---------|
| Task definitions | `RegisterTaskDefinition`, `DescribeTaskDefinition`, `ListTaskDefinitions`, `DeregisterTaskDefinition` |
| Tasks | `RunTask`, `DescribeTasks`, `ListTasks`, `StopTask` |
| Services | `CreateService`, `UpdateService`, `DeleteService`, `DescribeServices`, `ListServices` with DesiredCount lab reconciler (start/stop nested tasks toward desired). No awsvpc ENI; `RunTask` rejects non-empty `networkConfiguration.awsvpcConfiguration` |
| Clusters | `DescribeClusters`, `ListClusters` (default cluster `default` seeded per account) |
| Roles | `RegisterTaskDefinition`, `RunTask`, `CreateService`, and `UpdateService` (task definition or DesiredCount>0) require `iam:PassRole` on `taskRoleArn` and `executionRoleArn`. Role trust must Allow `sts:AssumeRole` for `ecs-tasks.amazonaws.com`. Service reconcile fails closed if task-def roles diverge from the roles PassRole'd at create/update |
| Compute | Nested containers via Compose `noctaxris-engine` (DinD, TLS on port 2376). Tasks run on Internal network `noctaxris-ecs` without host-gateway ExtraHosts by default. Opt in with `NOCTAXRIS_INJECT_ECS_HOST_GATEWAY=1` or `docker/compose.lab-ecs-host-gateway.yaml` for nested task→API labs (see [ops.md](../ops.md#compose-overlays-lab-opt-in)). Nested tasks drop all Linux capabilities (`CapDrop: ALL`). No host `docker.sock` on the API container. After the container exits, task status becomes `STOPPED` (background reaper plus sync on `DescribeTasks` / `ListTasks`). Live RunTask requires a healthy engine |
| Task role session | Temporary AWS_* credentials for the task role injected into the container (same mint pattern as Lambda Invoke). `ExpiresAt` is wall clock (not lab `SetClock`) |
| Lab registry images | Task definitions may reference `127.0.0.1:4566/ACCOUNT/REPO:tag`. RunTask issues a registry token as the **execution role ARN** and performs a single authenticated pull inside `RunECSTask` (no unauthenticated re-pull). The execution role must Allow `ecr:BatchGetImage` |

Task definitions, tasks, and cluster metadata live in SQLite.

### Task credentials (container metadata)

Nested `RunTask` with minted `AWS_*` maps `169.254.170.2` to sidecar `noctaxris-ecs-imds` on Internal `noctaxris-ecs` (CodeBuild and Batch share this path). The sidecar is cleartext HTTP inside DinD only: Compose never publishes `:9254` (or any IMDS port) on the operator host. AWS SDKs GET `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, which is `/v2/credentials/<uuid>` per the ECS task IAM role docs. The lab also sets `AWS_CONTAINER_CREDENTIALS_FULL_URI` (`http://169.254.170.2:9254/v2/credentials/<uuid>`) because the sidecar listens on `:9254`; relative URI alone still assumes `:80`.

The sidecar GET-serves that exact UUID file only. `GET /v2/credentials/` and any other path or method return 404 (no directory listing of sibling task-role JSON). After the task container starts, the credential UUID is peer-bound to that task's address on `noctaxris-ecs` so other nested peers cannot read it by UUID alone. `StopTask` / nested `StopECSTask` deletes the credential and peer files. Residual: cleartext on the Internal network to the owning task peer only.

### Authz notes

ECS control-plane APIs use identity `EvaluateFull` on cluster, task-definition, or task ARNs.

`RegisterTaskDefinition` and `RunTask` call `CheckPassRole` for both role ARNs with service principal `ecs-tasks.amazonaws.com`.

Task role credentials are mirrored to the `noctaxris-ecs` IMDS sidecar. Each credential document is pinned to the task's address on that network, and the sidecar refuses to serve a document until the pin exists. A sibling task therefore cannot read another task's credentials, and a task that asks before the pin completes retries rather than reading a document any peer could fetch.

Without `NOCTAXRIS_DOCKER_HOST`, `RunTask` returns compute unavailable.

## How to verify / CLI smoke

Shared Compose and env setup: [index.md](index.md#shared-verification). Compose must include `noctaxris-engine`. Push a lab image first (see [ecr.md](ecr.md#how-to-verify--cli-smoke)).

```bash
ACCOUNT=$(aws sts get-caller-identity --endpoint-url "$EP" --query Account --output text)
REPO="noctaxris-lab-$RANDOM"

aws ecr create-repository --repository-name "$REPO" --endpoint-url "$EP"
PASS=$(aws ecr get-login-password --endpoint-url "$EP")
echo "$PASS" | docker login --username AWS --password-stdin 127.0.0.1:4566
docker pull alpine:3.23
docker tag alpine:3.23 "127.0.0.1:4566/${ACCOUNT}/${REPO}:lab"
docker push "127.0.0.1:4566/${ACCOUNT}/${REPO}:lab"

ECS_TRUST='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}]}'

aws iam create-role --role-name LabECSTaskRole --assume-role-policy-document "$ECS_TRUST" --endpoint-url "$EP"
aws iam create-role --role-name LabECSExecRole --assume-role-policy-document "$ECS_TRUST" --endpoint-url "$EP"

TASK_ROLE=$(aws iam get-role --role-name LabECSTaskRole --endpoint-url "$EP" --query Role.Arn --output text)
EXEC_ROLE=$(aws iam get-role --role-name LabECSExecRole --endpoint-url "$EP" --query Role.Arn --output text)

IMAGE="127.0.0.1:4566/${ACCOUNT}/${REPO}:lab"
CONTAINERS="[{\"name\":\"app\",\"image\":\"${IMAGE}\",\"essential\":true,\"command\":[\"echo\",\"ecs-ok\"]}]"

aws ecs register-task-definition \
  --family noctaxris-lab \
  --task-role-arn "$TASK_ROLE" \
  --execution-role-arn "$EXEC_ROLE" \
  --container-definitions "$CONTAINERS" \
  --endpoint-url "$EP"

aws ecs run-task --cluster default --task-definition noctaxris-lab --endpoint-url "$EP"
aws ecs list-tasks --cluster default --endpoint-url "$EP"
```

CreateService with DesiredCount 0 (no nested start). Scale DesiredCount up only when DinD is available.

```bash
aws ecs create-service \
  --cluster default \
  --service-name noctaxris-svc \
  --task-definition noctaxris-lab \
  --desired-count 0 \
  --endpoint-url "$EP"
aws ecs list-services --cluster default --endpoint-url "$EP"
```

Expect `register-task-definition` to fail without both role ARNs. Expect `run-task` to return a task ARN when DinD is up. Expect `list-tasks` to include the task. After a short-lived command exits, `describe-tasks` should show `STOPPED` without calling `stop-task`.

## Out of lab scope

- Load balancers, `awsvpc` networking, capacity providers, ECS Exec, Service Connect (out of lab scope; task def + RunTask + DesiredCount reconciler is marketed light ECS)
- Autoscaling, circuit breakers, placement constraints, EBS volumes, Firelens matrix (out of lab scope)
- Cross-account or multi-cluster depth beyond same-account `default` (out of lab scope)
- Fully rootless nested engine (out of lab scope; default Compose already uses restricted DinD without `privileged: true`; privileged opt-in is `compose.engine-privileged.yaml` — see [security-defaults.md](../security-defaults.md))
