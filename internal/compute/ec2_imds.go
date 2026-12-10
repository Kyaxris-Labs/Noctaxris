package compute

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

const (
	// EC2IMDSLinkLocal is the classic EC2 metadata address (ExtraHosts → sidecar).
	EC2IMDSLinkLocal = "169.254.169.254"

	// EC2IMDSListenPort is the sidecar listen port inside noctaxris-ec2.
	// High port keeps CapDrop ALL (no CAP_NET_BIND_SERVICE). Labs and SDKs
	// should use AWS_EC2_METADATA_SERVICE_ENDPOINT (includes host+port).
	EC2IMDSListenPort = 9255

	// EC2IMDSContainerName is the long-lived DinD sidecar on noctaxris-ec2.
	EC2IMDSContainerName = "noctaxris-ec2-imds"

	// EC2IMDSImage reuses the ECS credentials mirror base (allowlisted).
	EC2IMDSImage = ECSIMDSImage

	ec2IMDSDocRoot = "/www/by-ip"
	labelEC2IMDS   = "noctaxris.imds"

	// IMDSv2 session TTL bounds, in seconds. AWS accepts 1 through six hours.
	ec2IMDSTokenTTLMin = 1
	ec2IMDSTokenTTLMax = 21600

	ec2IMDSHandlerScript = "/tmp/noctaxris-ec2-imds.py"
)

// EC2IMDSRoleSession is optional role-session material copied into the
// per-IP metadata file. The sidecar returns these values and does not mint keys.
type EC2IMDSRoleSession struct {
	AccessKeyID     string
	SecretAccessKey string
	Token           string
	Expiration      string
	LastUpdated     string
}

// EC2IMDSMeta is the per-instance payload served by the EC2 IMDS sidecar.
// Lookup is by the requesting container's noctaxris-ec2 address.
type EC2IMDSMeta struct {
	InstanceID string `json:"instance-id"`
	LocalIPv4  string `json:"local-ipv4"`
	AMIID      string `json:"ami-id"`
	// IAMRole is listed under iam/security-credentials/ when non-empty.
	IAMRole string `json:"iam-role,omitempty"`
	// Role session fields are written into the metadata file when IAMRole is set.
	// SecretAccessKey is never logged.
	AccessKeyID     string `json:"AccessKeyId,omitempty"`
	SecretAccessKey string `json:"SecretAccessKey,omitempty"`
	Token           string `json:"Token,omitempty"`
	Expiration      string `json:"Expiration,omitempty"`
	LastUpdated     string `json:"LastUpdated,omitempty"`
}

// ec2IMDSCredentialDocument is the IMDSv2 security-credentials JSON shape.
type ec2IMDSCredentialDocument struct {
	Code            string `json:"Code"`
	LastUpdated     string `json:"LastUpdated"`
	Type            string `json:"Type"`
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	Token           string `json:"Token"`
	Expiration      string `json:"Expiration"`
}

type ec2IMDSMetaFile struct {
	EC2IMDSMeta
	CredentialDocument string `json:"credential-document,omitempty"`
}

// parseEC2IMDSTokenTTL accepts an X-aws-ec2-metadata-token-ttl-seconds value.
// The granted TTL is an integer from 1 through 21600. Missing, non-integer,
// and out-of-range values are rejected. The raw header is not echoed.
func parseEC2IMDSTokenTTL(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 5 {
		return 0, fmt.Errorf("compute: ec2 imds token ttl must be %d through %d", ec2IMDSTokenTTLMin, ec2IMDSTokenTTLMax)
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("compute: ec2 imds token ttl must be an integer")
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < ec2IMDSTokenTTLMin || n > ec2IMDSTokenTTLMax {
		return 0, fmt.Errorf("compute: ec2 imds token ttl must be %d through %d", ec2IMDSTokenTTLMin, ec2IMDSTokenTTLMax)
	}
	return n, nil
}

// formatEC2IMDSCredentialJSON builds the role credential document from meta.
// It does not mint keys. An empty IAMRole is an error and the error text
// does not include SecretAccessKey.
func formatEC2IMDSCredentialJSON(meta EC2IMDSMeta) ([]byte, error) {
	if strings.TrimSpace(meta.IAMRole) == "" {
		return nil, fmt.Errorf("compute: ec2 imds credentials require an iam role")
	}
	doc := ec2IMDSCredentialDocument{
		Code:            "Success",
		LastUpdated:     strings.TrimSpace(meta.LastUpdated),
		Type:            "AWS-HMAC",
		AccessKeyID:     strings.TrimSpace(meta.AccessKeyID),
		SecretAccessKey: strings.TrimSpace(meta.SecretAccessKey),
		Token:           strings.TrimSpace(meta.Token),
		Expiration:      strings.TrimSpace(meta.Expiration),
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(&doc); err != nil {
		return nil, fmt.Errorf("compute: ec2 imds credential json: %w", err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// ec2IMDSMetaFileJSON is the per-IP document written at registration.
// When IAMRole is empty, credential fields are dropped and the credentials
// path stays 404. SecretAccessKey is not placed in the error string.
func ec2IMDSMetaFileJSON(meta EC2IMDSMeta) ([]byte, error) {
	meta.IAMRole = strings.TrimSpace(meta.IAMRole)
	meta.AccessKeyID = strings.TrimSpace(meta.AccessKeyID)
	meta.SecretAccessKey = strings.TrimSpace(meta.SecretAccessKey)
	meta.Token = strings.TrimSpace(meta.Token)
	meta.Expiration = strings.TrimSpace(meta.Expiration)
	meta.LastUpdated = strings.TrimSpace(meta.LastUpdated)
	fileMeta := meta
	file := ec2IMDSMetaFile{EC2IMDSMeta: fileMeta}
	if fileMeta.IAMRole == "" {
		file.AccessKeyID = ""
		file.SecretAccessKey = ""
		file.Token = ""
		file.Expiration = ""
		file.LastUpdated = ""
	} else {
		doc, err := formatEC2IMDSCredentialJSON(fileMeta)
		if err != nil {
			return nil, err
		}
		file.CredentialDocument = string(doc)
	}
	body, err := json.Marshal(file)
	if err != nil {
		return nil, fmt.Errorf("compute: ec2 imds meta json: %w", err)
	}
	return body, nil
}

// EC2IMDSEndpointEnv returns AWS_EC2_METADATA_SERVICE_ENDPOINT for the lab port.
func EC2IMDSEndpointEnv() map[string]string {
	return map[string]string{
		"AWS_EC2_METADATA_SERVICE_ENDPOINT": fmt.Sprintf(
			"http://%s:%d", EC2IMDSLinkLocal, EC2IMDSListenPort,
		),
	}
}

// attachEC2IMDSHosts ensures the EC2 IMDS sidecar and returns ExtraHosts + endpoint env.
// Failures are returned to the caller; StartEC2Instance treats them as best-effort.
func (c *Client) attachEC2IMDSHosts(ctx context.Context) (extraHosts []string, endpointEnv map[string]string, err error) {
	ip, err := c.ensureEC2IMDSMirror(ctx)
	if err != nil {
		return nil, nil, err
	}
	return []string{EC2IMDSLinkLocal + ":" + ip}, EC2IMDSEndpointEnv(), nil
}

func ec2IMDSSidecarCmd() string {
	script := ec2IMDSHandlerPython(ec2IMDSDocRoot, EC2IMDSListenPort, "0.0.0.0")
	return fmt.Sprintf(
		"mkdir -p %s && cat > %s <<'PY'\n%s\nPY\nexec python %s",
		ec2IMDSDocRoot, ec2IMDSHandlerScript, script, ec2IMDSHandlerScript,
	)
}

// ec2IMDSHandlerPython is the sidecar HTTP server.
// IPv6 metadata is not served. fd00:ec2::254 is not assigned on the IPv4
// bridge, so this server binds the given IPv4 address only.
// PUT /latest/api/token and GET metadata token checks stay in this script.
// Credential JSON is read from the metadata file. This process does not mint keys.
func ec2IMDSHandlerPython(root string, port int, bind string) string {
	if strings.TrimSpace(bind) == "" {
		bind = "0.0.0.0"
	}
	return fmt.Sprintf(`# IPv6 metadata is not served. fd00:ec2::254 is not assigned on the IPv4 bridge.
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(%q)
PORT = %d
BIND = %q
TTL_MIN = %d
TTL_MAX = %d
ROOT.mkdir(parents=True, exist_ok=True)
TOKENS = {}
TOKENS_LOCK = threading.Lock()

def parse_ttl(raw):
    if raw is None:
        return None
    s = raw.strip()
    if not s or len(s) > 5:
        return None
    for ch in s:
        if ch < "0" or ch > "9":
            return None
    n = int(s)
    if n < TTL_MIN or n > TTL_MAX:
        return None
    return n

def mint_token(ip, ttl):
    tok = secrets.token_urlsafe(32)
    now = time.time()
    exp = now + ttl
    with TOKENS_LOCK:
        dead = [k for k, rec in TOKENS.items() if rec[1] <= now]
        for k in dead:
            TOKENS.pop(k, None)
        TOKENS[tok] = (ip, exp)
    return tok

def token_ok(ip, tok):
    if not tok:
        return False
    now = time.time()
    with TOKENS_LOCK:
        rec = TOKENS.get(tok)
        if rec is None:
            return False
        bound_ip, exp = rec
        if now >= exp:
            TOKENS.pop(tok, None)
            return False
        if bound_ip != ip:
            return False
        return True

def meta_for(ip):
    p = ROOT / (ip + ".json")
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text())
    except Exception:
        return None

def credential_body(meta):
    doc = meta.get("credential-document")
    if isinstance(doc, str) and doc != "":
        return doc
    role = (meta.get("iam-role") or "").strip()
    if not role:
        return None
    return json.dumps({
        "Code": "Success",
        "LastUpdated": meta.get("LastUpdated") or "",
        "Type": "AWS-HMAC",
        "AccessKeyId": meta.get("AccessKeyId") or "",
        "SecretAccessKey": meta.get("SecretAccessKey") or "",
        "Token": meta.get("Token") or "",
        "Expiration": meta.get("Expiration") or "",
    }, separators=(",", ":"))

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        return
    def write_bytes(self, data, content_type, extra_headers=None):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if extra_headers:
            for key, value in extra_headers:
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)
    def do_PUT(self):
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        if path != "/latest/api/token":
            self.send_error(404)
            return
        ttl = parse_ttl(self.headers.get("X-aws-ec2-metadata-token-ttl-seconds"))
        if ttl is None:
            self.send_error(400)
            return
        tok = mint_token(self.client_address[0], ttl)
        self.write_bytes(
            tok.encode(),
            "text/plain",
            [("X-aws-ec2-metadata-token-ttl-seconds", str(ttl))],
        )
    def do_GET(self):
        tok = self.headers.get("X-aws-ec2-metadata-token")
        if tok is not None:
            tok = tok.strip()
        else:
            tok = ""
        if not token_ok(self.client_address[0], tok):
            self.send_error(401)
            return
        meta = meta_for(self.client_address[0])
        if meta is None:
            self.send_error(404)
            return
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        if path == "/latest/meta-data/instance-id":
            self.write_bytes(str(meta.get("instance-id", "")).encode(), "text/plain")
            return
        if path == "/latest/meta-data/local-ipv4":
            self.write_bytes(str(meta.get("local-ipv4", "")).encode(), "text/plain")
            return
        if path == "/latest/meta-data/ami-id":
            self.write_bytes(str(meta.get("ami-id", "")).encode(), "text/plain")
            return
        if path == "/latest/meta-data/iam/security-credentials":
            role = (meta.get("iam-role") or "").strip()
            body = (role + "\n") if role else ""
            self.write_bytes(body.encode(), "text/plain")
            return
        if path.startswith("/latest/meta-data/iam/security-credentials/"):
            role = path.rsplit("/", 1)[-1]
            want = (meta.get("iam-role") or "").strip()
            if not want or role != want:
                self.send_error(404)
                return
            body = credential_body(meta)
            if not body:
                self.send_error(404)
                return
            self.write_bytes(body.encode(), "application/json")
            return
        self.send_error(404)

ThreadingHTTPServer((BIND, PORT), H).serve_forever()
`, root, port, bind, ec2IMDSTokenTTLMin, ec2IMDSTokenTTLMax)
}

func ec2IMDSCmdServesV2(cmd []string) bool {
	joined := strings.Join(cmd, "\n")
	return strings.Contains(joined, "/latest/api/token") &&
		strings.Contains(joined, "X-aws-ec2-metadata-token") &&
		strings.Contains(joined, "send_error(401)")
}

// ensureEC2IMDSMirror starts the IPv4 IMDSv2 sidecar on noctaxris-ec2.
// IPv6 metadata is not served. fd00:ec2::254 is not assigned on the IPv4
// internal bridge, and this function does not bind or route that address.
func (c *Client) ensureEC2IMDSMirror(ctx context.Context) (string, error) {
	if c == nil || c.cli == nil {
		return "", fmt.Errorf("compute: client unavailable")
	}
	if _, err := c.EnsureEC2Network(ctx); err != nil {
		return "", err
	}
	if ip, ok := c.ec2IMDSRunningIP(ctx); ok {
		return ip, nil
	}
	_ = c.removeEC2IMDSContainer(ctx)

	if err := c.pullImage(ctx, EC2IMDSImage); err != nil {
		return "", fmt.Errorf("compute: pull ec2 imds image: %w", err)
	}

	// Route by client IP so instances share one sidecar. No PortBindings
	// (DinD-internal only).
	cmd := ec2IMDSSidecarCmd()

	sec := nestedTaskSecurity(64)
	hostConfig := &container.HostConfig{
		AutoRemove:   false,
		NetworkMode:  container.NetworkMode(EC2NetworkName),
		PortBindings: nil,
		Privileged:   false,
		CapDrop:      append([]string(nil), sec.CapDrop...),
		SecurityOpt:  append([]string(nil), sec.SecurityOpt...),
		Resources:    nestedTaskResources(sec),
	}
	cfg := &container.Config{
		Image: EC2IMDSImage,
		Cmd:   []string{"/bin/sh", "-c", cmd},
		Labels: map[string]string{
			LabelManaged: "true",
			labelEC2IMDS: "ec2",
		},
	}
	netCfg := &network.NetworkingConfig{
		EndpointsConfig: map[string]*network.EndpointSettings{
			EC2NetworkName: {},
		},
	}
	create, err := c.cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config:           cfg,
		HostConfig:       hostConfig,
		NetworkingConfig: netCfg,
		Name:             EC2IMDSContainerName,
	})
	if err != nil {
		_ = c.removeEC2IMDSContainer(ctx)
		create, err = c.cli.ContainerCreate(ctx, client.ContainerCreateOptions{
			Config:           cfg,
			HostConfig:       hostConfig,
			NetworkingConfig: netCfg,
			Name:             EC2IMDSContainerName,
		})
		if err != nil {
			return "", fmt.Errorf("compute: ec2 imds create: %w", err)
		}
	}
	if _, err := c.cli.ContainerStart(ctx, create.ID, client.ContainerStartOptions{}); err != nil {
		_, _ = c.cli.ContainerRemove(context.Background(), create.ID, client.ContainerRemoveOptions{Force: true})
		return "", fmt.Errorf("compute: ec2 imds start: %w", err)
	}
	ip, ok := c.ec2IMDSRunningIP(ctx)
	if !ok {
		return "", fmt.Errorf("compute: ec2 imds has no address on %s", EC2NetworkName)
	}
	return ip, nil
}

func (c *Client) ec2IMDSRunningIP(ctx context.Context) (string, bool) {
	inspRes, err := c.cli.ContainerInspect(ctx, EC2IMDSContainerName, client.ContainerInspectOptions{})
	if err != nil {
		return "", false
	}
	insp := inspRes.Container
	if insp.State == nil || !insp.State.Running {
		return "", false
	}
	if insp.NetworkSettings == nil || insp.NetworkSettings.Networks == nil {
		return "", false
	}
	ep, ok := insp.NetworkSettings.Networks[EC2NetworkName]
	if !ok || ep == nil {
		return "", false
	}
	ip := ep.IPAddress
	if !ip.IsValid() {
		return "", false
	}
	if insp.Config == nil || !ec2IMDSCmdServesV2(insp.Config.Cmd) {
		return "", false
	}
	return ip.String(), true
}

func (c *Client) removeEC2IMDSContainer(ctx context.Context) error {
	_, err := c.cli.ContainerRemove(ctx, EC2IMDSContainerName, client.ContainerRemoveOptions{Force: true})
	if err == nil || cerrdefs.IsNotFound(err) {
		return nil
	}
	return err
}

// registerEC2IMDSMeta writes instance metadata keyed by the instance container IP.
func (c *Client) registerEC2IMDSMeta(ctx context.Context, clientIP string, meta EC2IMDSMeta) error {
	ip := strings.TrimSpace(clientIP)
	if ip == "" {
		return fmt.Errorf("compute: ec2 imds client IP is required")
	}
	body, err := ec2IMDSMetaFileJSON(meta)
	if err != nil {
		return err
	}
	inspRes, err := c.cli.ContainerInspect(ctx, EC2IMDSContainerName, client.ContainerInspectOptions{})
	if err != nil {
		return fmt.Errorf("compute: ec2 imds register inspect: %w", err)
	}
	insp := inspRes.Container
	if err := c.clearEC2IMDSFile(ctx, insp.ID, ip); err != nil {
		return err
	}
	path := ec2IMDSDocRoot + "/" + ip + ".json"
	res, err := c.Exec(ctx, ExecOpts{
		ContainerID: insp.ID,
		Cmd: []string{
			"/bin/sh", "-c",
			`mkdir -p "$(dirname "$NOCTAXRIS_IMDS_PATH")" && printf '%s' "$NOCTAXRIS_IMDS_JSON" > "$NOCTAXRIS_IMDS_PATH"`,
		},
		Env: []string{
			"NOCTAXRIS_IMDS_PATH=" + path,
			"NOCTAXRIS_IMDS_JSON=" + string(body),
		},
	})
	if err != nil {
		return fmt.Errorf("compute: ec2 imds register exec: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("compute: ec2 imds register exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

// clearEC2IMDSFile removes the role document for one instance address so a
// later container on that address cannot read the previous role.
func (c *Client) clearEC2IMDSFile(ctx context.Context, sidecarID, clientIP string) error {
	ip := strings.TrimSpace(clientIP)
	if ip == "" || strings.ContainsAny(ip, "/\\") || strings.Contains(ip, "..") {
		return fmt.Errorf("compute: ec2 imds client IP is required")
	}
	path := ec2IMDSDocRoot + "/" + ip + ".json"
	res, err := c.Exec(ctx, ExecOpts{
		ContainerID: sidecarID,
		Cmd:         []string{"/bin/sh", "-c", `rm -f "$NOCTAXRIS_IMDS_PATH"`},
		Env:         []string{"NOCTAXRIS_IMDS_PATH=" + path},
	})
	if err != nil {
		return fmt.Errorf("compute: ec2 imds clear exec: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("compute: ec2 imds clear exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

// ContainerNetworkIP returns the container IPv4 on networkName (e.g. noctaxris-ec2).
func (c *Client) ContainerNetworkIP(ctx context.Context, containerID, networkName string) (string, error) {
	if c == nil || c.cli == nil {
		return "", fmt.Errorf("compute: client unavailable")
	}
	cid := strings.TrimSpace(containerID)
	netName := strings.TrimSpace(networkName)
	if cid == "" || netName == "" {
		return "", fmt.Errorf("compute: container ID and network name are required")
	}
	inspRes, err := c.cli.ContainerInspect(ctx, cid, client.ContainerInspectOptions{})
	if err != nil {
		return "", fmt.Errorf("compute: container inspect: %w", err)
	}
	insp := inspRes.Container
	if insp.NetworkSettings == nil || insp.NetworkSettings.Networks == nil {
		return "", fmt.Errorf("compute: container has no network settings")
	}
	ep, ok := insp.NetworkSettings.Networks[netName]
	if !ok || ep == nil {
		return "", fmt.Errorf("compute: container not on network %s", netName)
	}
	ip := ep.IPAddress
	if !ip.IsValid() {
		return "", fmt.Errorf("compute: container has no IP on %s", netName)
	}
	return ip.String(), nil
}
