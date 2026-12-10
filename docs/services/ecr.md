# ECR

**Status:** shipped

Lab-complete ECR core: repository CRUD, authorization tokens, repository policies, image metadata APIs, and a Docker Registry HTTP API V2 path on the same loopback listener (`127.0.0.1:4566`). JSON control plane via `X-Amz-Target: AmazonEC2ContainerRegistry_V*` or service `ecr` with JSON body.

## Implemented

| Area | Actions |
|------|---------|
| Repositories | `CreateRepository`, `DescribeRepositories`, `DeleteRepository` |
| Auth | `GetAuthorizationToken` (base64 `AWS:password`, lab proxy endpoint on loopback) |
| Repository policy | `GetRepositoryPolicy`, `SetRepositoryPolicy`, `DeleteRepositoryPolicy` |
| Images | `PutImage`, `BatchGetImage`, `ListImages`, `BatchDeleteImage`, `GetDownloadUrlForLayer` |
| Registry V2 | `GET /v2/`, blob upload (monolithic PUT or chunked `PATCH` then finalize `PUT` with `digest`), manifest GET/PUT/HEAD, tags list. Manifest `Content-Type` is the stored `mediaType` (image manifest, manifest list, or OCI index). `GET`/`POST` `/v2/token` returns Docker Registry token JSON (`token` / `access_token`) for the `GetAuthorizationToken` password. `WWW-Authenticate` Bearer realm points at `/v2/token` |
| DinD sync | On manifest PUT with a tag, pull the image into `noctaxris-engine` so ECS and Lambda Image paths can use lab registry refs |

Repository URI for docker login and push: `127.0.0.1:4566/ACCOUNT/REPOSITORY` (account from `sts get-caller-identity`). Blobs and manifests persist under the data volume. Control-plane `PutImage` stores the manifest body at a relative path under the data root (same layout as Registry V2). A manifest list (`application/vnd.docker.distribution.manifest.list.v2+json`) or OCI index (`application/vnd.oci.image.index.v1+json`) is stored by digest, and an `imageTag` points at that index. A platform manifest can be stored with `PutImage` and no tag, then fetched by digest. Tag GET returns that index and its media type when `Accept` includes an index or list type, including when a platform media type has a higher quality. Digest GET returns the object stored at that digest and its own media type. The registry does not choose a single platform from an index. Tag GET refuses paths that escape the data root.

`BatchGetImage` returns `imageManifest` as the stored manifest document. `imageDigest` and `imageTag` stay on `imageId`. An `imageTag` that points at an index returns the index document. An `imageDigest` of a platform manifest returns that document.

An action signed for `ecr` stays an `ecr` action, including a Query `Action` whose short name another service also uses. An unknown `ecr` action is not implemented, and it is not answered by that other service.

`CreateRepository` rejects a name that escapes the registry tree: a backslash, `..`, an empty or `.` segment, or a leading or trailing `/`. `BatchDeleteImage` removes the manifest file and forgets blob associations that no remaining image still names.

`GetDownloadUrlForLayer` returns `downloadUrl` for a blob uploaded to that repository at `<origin>/v2/<account>/<repository>/blobs/<digest>?token=<scoped layer token>`. `NOCTAXRIS_PUBLIC_URL` pins the origin. Empty uses a non-loopback request Host, otherwise the listen address. The scheme is `https` when the pinned URL is `https` or the API request is TLS. The token is a scoped layer token (`IssueScopedAuthorizationToken`): it names that repository and that layer digest, expires after 15 minutes, and is accepted only for a `GET` or `HEAD` of that exact blob. It is not a registry credential, so the same value used as `Authorization: Bearer` cannot list tags, push a manifest, or read another blob. Blob GET and HEAD accept the query token. Other registry methods do not. Blobs share one content-addressed directory, and a repository can serve a digest only after that repository uploaded it. A missing digest, or a digest uploaded to another repository, is `LayersNotFoundException` and does not include a URL. Registry blob GET and HEAD for that case are `BLOB_UNKNOWN`. A manifest that names another repository's digest is rejected (`LayersNotFoundException` on `PutImage`, `BLOB_UNKNOWN` on registry manifest PUT) and does not grant the bytes. A digest that has no blob yet can still be named in a stored manifest; downloading it stays `LayersNotFoundException`. Deleting a repository drops its blob associations.

### Authz notes

Repository-scoped APIs use `authorizeDataplaneOR` with the repository owner account from the repository ARN (or `registryId` when resolving). Same-account access: allow if identity **or** repository policy Allows. Cross-account access: allow only when identity **and** repository policy both Allow. Empty repository policy denies cross-account callers. Explicit Deny in either wins. Org SCP/RCP filters apply before evaluation. When identity Allows, permissions boundary and session intersect.

Registry V2 (`/v2/...`) validates the ECR authorization token, then runs the same `authorizeECR` dual-eval path as the JSON APIs for the mapped action (`PutImage`, `BatchGetImage`, `ListImages`, layer upload actions). Tokens issued for ECS/Batch/CodeBuild/Lambda Image pulls store an IAM role ARN as principal (not a bare service name) so Registry V2 can EvaluateFull. A principal that can only call `ecr:GetAuthorizationToken` cannot push or pull arbitrary repositories via the registry path.

`GetAuthorizationToken` uses identity eval on `Resource: *`.

`GetDownloadUrlForLayer` uses the same repository dual-eval as a blob read. The catalog action is `ecr:GetDownloadUrlForLayer` when that action is known, and `ecr:BatchGetImage` otherwise.

`CreateRepository` uses identity `EvaluateFull` on the repository ARN (no policy yet).

Pass `registryId` with `DescribeRepositories` or `BatchGetImage` to address another account registry. A list of another registry returns only repositories the caller is allowed to see. An identity Allow on `Resource: *` does not list a foreign repository that has no policy.

Every mutation after repository resolution addresses the repository that was authorized, not the caller account. `SetRepositoryPolicy`, `DeleteRepositoryPolicy`, `PutImage`, and `BatchDeleteImage` write to the owning account, so a cross-account call that is authorized on a foreign repository ARN changes that registry.

A blob upload session belongs to the account and repository that opened it. A `PATCH` or finalize `PUT` that names another repository's upload id is `BLOB_UPLOAD_UNKNOWN`, which keeps authorization per repository.

`PutImage` requires `imageDigest` to be the SHA-256 of `imageManifest`, as on the registry v2 `PUT` path. A mismatch is `InvalidParameterException`, so a digest cannot be bound to content that was never hashed.

A repository that does not exist is not reported before authorization. A missing repository authorizes against the repository ARN built from `repositoryName` (and `registryId` when given), then reports `RepositoryNotFoundException` or `AccessDeniedException`.

## How to verify / CLI smoke

Shared Compose and env setup: [index.md](index.md#shared-verification). Compose must include `noctaxris-engine` so manifest PUT can sync images into DinD.

```bash
ACCOUNT=$(aws sts get-caller-identity --endpoint-url "$EP" --query Account --output text)
REPO="noctaxris-lab-$RANDOM"

aws ecr create-repository --repository-name "$REPO" --endpoint-url "$EP"

PASS=$(aws ecr get-login-password --endpoint-url "$EP")
echo "$PASS" | docker login --username AWS --password-stdin 127.0.0.1:4566

docker pull alpine:3.20
docker tag alpine:3.20 "127.0.0.1:4566/${ACCOUNT}/${REPO}:lab"
docker push "127.0.0.1:4566/${ACCOUNT}/${REPO}:lab"

aws ecr list-images --repository-name "$REPO" --endpoint-url "$EP"
```

Repository policy via `SetRepositoryPolicy`:

```bash
POLICY='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ecr:BatchGetImage","Resource":"*","Principal":{"AWS":"*"}}]}'

aws ecr set-repository-policy \
  --repository-name "$REPO" \
  --policy-text "$POLICY" \
  --endpoint-url "$EP"
```

Expect `create-repository` to return a repository URI under `127.0.0.1:4566`. Expect `docker login` to succeed after `get-login-password` (Docker exchanges Basic credentials at `/v2/token` for a Bearer token matching that password). Expect `docker push` to succeed. Expect `list-images` to show the `lab` tag after push.

Two-account cross-account describe (member account B owns the repository, member account A user describes via dual eval):

```bash
aws ecr set-repository-policy --repository-name "$REPO" --endpoint-url "$EP" --profile account-b \
  --policy-text '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::ACCOUNT_A:user/reader"},"Action":"ecr:DescribeRepositories","Resource":"*"}]}'
aws ecr describe-repositories --registry-id ACCOUNT_B --repository-names "$REPO" \
  --endpoint-url "$EP" --profile account-a
```

## Out of lab scope

- Image scanning, replication, lifecycle policies, public galleries (out of lab scope; repo + Registry V2 + DinD sync cover lab Image/ECS pulls)
- OCI referrers (out of lab scope)
- Fully rootless nested engine (out of lab scope; restricted DinD is the default; see [security-defaults.md](../security-defaults.md))
