package compute

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseEC2IMDSTokenTTL(t *testing.T) {
	t.Parallel()
	ok := []struct {
		in   string
		want int
	}{
		{"1", 1},
		{"21600", 21600},
		{" 60 ", 60},
		{"00060", 60},
		{"21600 ", 21600},
	}
	for _, tc := range ok {
		got, err := parseEC2IMDSTokenTTL(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("parse %q = %d, %v; want %d", tc.in, got, err, tc.want)
		}
	}
	bad := []string{
		"",
		"   ",
		"0",
		"21601",
		"-1",
		"1.5",
		"+60",
		"abc",
		"60\r\nX-Injected: 1",
		"999999",
	}
	for _, in := range bad {
		if _, err := parseEC2IMDSTokenTTL(in); err == nil {
			t.Fatalf("parse %q succeeded", in)
		}
	}
}

func TestFormatEC2IMDSCredentialJSON(t *testing.T) {
	t.Parallel()
	secret := "wJalrXUtnFEMI/K7MDENG+bPxRfiCY"
	body, err := formatEC2IMDSCredentialJSON(EC2IMDSMeta{
		IAMRole:         "AppRole",
		AccessKeyID:     "ASIATESTKEY",
		SecretAccessKey: secret,
		Token:           "session-token",
		Expiration:      "2030-01-02T03:04:05Z",
		LastUpdated:     "2030-01-01T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]string
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"Code":            "Success",
		"LastUpdated":     "2030-01-01T00:00:00Z",
		"Type":            "AWS-HMAC",
		"AccessKeyId":     "ASIATESTKEY",
		"SecretAccessKey": secret,
		"Token":           "session-token",
		"Expiration":      "2030-01-02T03:04:05Z",
	}
	if len(doc) != len(want) {
		t.Fatalf("field count %d", len(doc))
	}
	for k, v := range want {
		if doc[k] != v {
			if k == "SecretAccessKey" {
				t.Fatal("SecretAccessKey mismatch")
			}
			t.Fatalf("%s=%q", k, doc[k])
		}
	}
	if !bytes.Contains(body, []byte(`"Type":"AWS-HMAC"`)) || !bytes.Contains(body, []byte(`"Code":"Success"`)) {
		t.Fatal("credential document missing Code or Type")
	}

	emptyRole, err := formatEC2IMDSCredentialJSON(EC2IMDSMeta{SecretAccessKey: secret})
	if err == nil || len(emptyRole) != 0 {
		t.Fatal("expected error without a role")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("error text included the secret")
	}

	bare, err := formatEC2IMDSCredentialJSON(EC2IMDSMeta{IAMRole: "AppRole"})
	if err != nil {
		t.Fatal(err)
	}
	var bareDoc map[string]string
	if err := json.Unmarshal(bare, &bareDoc); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"Code", "LastUpdated", "Type", "AccessKeyId", "SecretAccessKey", "Token", "Expiration"} {
		if _, ok := bareDoc[k]; !ok {
			t.Fatalf("missing %s in empty session document", k)
		}
	}
	if bareDoc["Code"] != "Success" || bareDoc["Type"] != "AWS-HMAC" {
		t.Fatalf("code=%q type=%q", bareDoc["Code"], bareDoc["Type"])
	}
}

func TestEC2IMDSMetaFileJSONDropsCredentialsWithoutRole(t *testing.T) {
	t.Parallel()
	secret := "should-not-be-stored"
	raw, err := ec2IMDSMetaFileJSON(EC2IMDSMeta{
		InstanceID:      "i-1",
		LocalIPv4:       "10.1.0.4",
		AMIID:           "ami-1",
		SecretAccessKey: secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(secret)) || bytes.Contains(raw, []byte("credential-document")) || bytes.Contains(raw, []byte("SecretAccessKey")) {
		t.Fatal("metadata file kept credential material without a role")
	}

	withRole, err := ec2IMDSMetaFileJSON(EC2IMDSMeta{
		InstanceID:      "i-2",
		IAMRole:         "AppRole",
		AccessKeyID:     "ASIATESTKEY",
		SecretAccessKey: secret,
		Token:           "session-token",
		Expiration:      "2030-01-02T03:04:05Z",
		LastUpdated:     "2030-01-01T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	var file ec2IMDSMetaFile
	if err := json.Unmarshal(withRole, &file); err != nil {
		t.Fatal(err)
	}
	if file.AccessKeyID != "ASIATESTKEY" || file.IAMRole != "AppRole" || file.CredentialDocument == "" {
		t.Fatal("metadata file missing role session fields")
	}
	if file.SecretAccessKey != secret {
		t.Fatal("SecretAccessKey was not stored for the role")
	}
	var doc map[string]string
	if err := json.Unmarshal([]byte(file.CredentialDocument), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["Code"] != "Success" || doc["Type"] != "AWS-HMAC" || doc["AccessKeyId"] != "ASIATESTKEY" || doc["Token"] != "session-token" {
		t.Fatal("credential-document shape mismatch")
	}
	if doc["SecretAccessKey"] != secret {
		t.Fatal("credential-document secret mismatch")
	}
}

func TestEC2IMDSHandlerPythonContainsIMDSv2(t *testing.T) {
	t.Parallel()
	src := ec2IMDSHandlerPython("/www/by-ip", EC2IMDSListenPort, "0.0.0.0")
	for _, needle := range []string{
		"def do_PUT",
		"/latest/api/token",
		"X-aws-ec2-metadata-token-ttl-seconds",
		"X-aws-ec2-metadata-token",
		"send_error(401)",
		"send_error(400)",
		"if bound_ip != ip:",
		"credential-document",
		"AWS-HMAC",
		`"Code": "Success"`,
		"IPv6 metadata is not served",
		fmt.Sprintf("TTL_MIN = %d", ec2IMDSTokenTTLMin),
		fmt.Sprintf("TTL_MAX = %d", ec2IMDSTokenTTLMax),
	} {
		if !strings.Contains(src, needle) {
			t.Fatalf("sidecar script missing %q", needle)
		}
	}
	if strings.Contains(src, "print(") {
		t.Fatal("sidecar script must not print responses")
	}
	if strings.Contains(src, `ThreadingHTTPServer(("fd00`) || strings.Contains(src, "fd00:ec2::254\",") {
		t.Fatal("sidecar must not bind the IPv6 metadata address")
	}
	cmd := ec2IMDSSidecarCmd()
	if !ec2IMDSCmdServesV2([]string{"/bin/sh", "-c", cmd}) {
		t.Fatal("sidecar command does not serve IMDSv2")
	}
	if ec2IMDSCmdServesV2([]string{"/bin/sh", "-c", "python -m http.server 9255"}) {
		t.Fatal("directory server must not count as IMDSv2")
	}
}

func TestStartEC2InstanceRegistersRoleSession(t *testing.T) {
	eng := newFakeEngine()
	cli, _ := newTestComputeClient(t, eng)
	secret := "registered-secret"
	res, err := cli.StartEC2Instance(context.Background(), EC2RunOpts{
		ImageURI:           "alpine:3.20",
		InstanceID:         "i-cred",
		AMIID:              "ami-cred",
		IamInstanceProfile: "AppRole",
		RoleSession: EC2IMDSRoleSession{
			AccessKeyID:     "ASIATESTKEY",
			SecretAccessKey: secret,
			Token:           "session-token",
			Expiration:      "2030-01-02T03:04:05Z",
			LastUpdated:     "2030-01-01T00:00:00Z",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.IMDSErr != nil {
		t.Fatal(res.IMDSErr)
	}
	raw := imdsJSONFromExecs(t, eng)
	var file ec2IMDSMetaFile
	if err := json.Unmarshal([]byte(raw), &file); err != nil {
		t.Fatal(err)
	}
	if file.InstanceID != "i-cred" || file.IAMRole != "AppRole" || file.LocalIPv4 != res.PrivateIP {
		t.Fatalf("instance=%q role=%q ip=%q private=%q", file.InstanceID, file.IAMRole, file.LocalIPv4, res.PrivateIP)
	}
	if file.AccessKeyID != "ASIATESTKEY" || file.SecretAccessKey != secret || file.CredentialDocument == "" {
		t.Fatal("registration did not write the role session")
	}
	var doc map[string]string
	if err := json.Unmarshal([]byte(file.CredentialDocument), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["Code"] != "Success" || doc["Type"] != "AWS-HMAC" || doc["Expiration"] != "2030-01-02T03:04:05Z" {
		t.Fatal("registered credential document shape mismatch")
	}
	if doc["SecretAccessKey"] != secret {
		t.Fatal("registered credential document secret mismatch")
	}
}

func imdsJSONFromExecs(t *testing.T, eng *fakeEngine) string {
	t.Helper()
	eng.mu.Lock()
	defer eng.mu.Unlock()
	for _, rec := range eng.execs {
		for _, env := range rec.Env {
			const prefix = "NOCTAXRIS_IMDS_JSON="
			if strings.HasPrefix(env, prefix) {
				return strings.TrimPrefix(env, prefix)
			}
		}
	}
	t.Fatal("metadata json was not registered")
	return ""
}

func TestEC2IMDSHandlerPythonTokenAndCredentials(t *testing.T) {
	py, ok := lookPathPython()
	if !ok {
		t.Skip("python not on PATH")
	}
	root := t.TempDir()
	secret := "handler-secret"
	writeIMDSMeta(t, root, "127.0.0.1", EC2IMDSMeta{
		InstanceID:      "i-py",
		LocalIPv4:       "127.0.0.1",
		AMIID:           "ami-py",
		IAMRole:         "AppRole",
		AccessKeyID:     "ASIATESTKEY",
		SecretAccessKey: secret,
		Token:           "session-token",
		Expiration:      "2030-01-02T03:04:05Z",
		LastUpdated:     "2030-01-01T00:00:00Z",
	})
	base, stderr := startEC2IMDSPython(t, py, root)
	client := &http.Client{Timeout: 3 * time.Second}

	putStatus(t, client, base, "", http.StatusBadRequest)
	putStatus(t, client, base, "0", http.StatusBadRequest)
	putStatus(t, client, base, "21601", http.StatusBadRequest)
	putStatus(t, client, base, "abc", http.StatusBadRequest)
	putStatus(t, client, base, "1.5", http.StatusBadRequest)
	putStatus(t, client, base, "+60", http.StatusBadRequest)

	shortTok, shortTTL := putToken(t, client, base, "00060")
	if shortTTL != "60" || shortTok == "" {
		t.Fatalf("granted ttl %q", shortTTL)
	}
	token, granted := putToken(t, client, base, "21600")
	if granted != "21600" || token == "" || token == shortTok {
		t.Fatalf("granted ttl %q", granted)
	}

	getStatus(t, client, base, "/latest/meta-data/instance-id", "", http.StatusUnauthorized)
	getStatus(t, client, base, "/latest/meta-data/instance-id", "not-a-token", http.StatusUnauthorized)
	if got := getBody(t, client, base, "/latest/meta-data/instance-id", token, http.StatusOK); got != "i-py" {
		t.Fatalf("instance-id %q", got)
	}
	if got := getBody(t, client, base, "/latest/meta-data/ami-id", token, http.StatusOK); got != "ami-py" {
		t.Fatalf("ami-id %q", got)
	}
	if got := getBody(t, client, base, "/latest/meta-data/local-ipv4", token, http.StatusOK); got != "127.0.0.1" {
		t.Fatalf("local-ipv4 %q", got)
	}
	if got := getBody(t, client, base, "/latest/meta-data/iam/security-credentials", token, http.StatusOK); got != "AppRole\n" {
		t.Fatalf("role list %q", got)
	}
	getStatus(t, client, base, "/latest/meta-data/iam/security-credentials/Other", token, http.StatusNotFound)

	credRaw := getBody(t, client, base, "/latest/meta-data/iam/security-credentials/AppRole", token, http.StatusOK)
	var doc map[string]string
	if err := json.Unmarshal([]byte(credRaw), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["Code"] != "Success" || doc["Type"] != "AWS-HMAC" || doc["AccessKeyId"] != "ASIATESTKEY" || doc["Expiration"] != "2030-01-02T03:04:05Z" {
		t.Fatal("handler credential document shape mismatch")
	}
	if doc["SecretAccessKey"] != secret || doc["Token"] != "session-token" {
		t.Fatal("handler credential document secret mismatch")
	}
	if strings.Contains(stderr.String(), secret) {
		t.Fatal("sidecar stderr contained the secret")
	}

	writeIMDSMeta(t, root, "127.0.0.1", EC2IMDSMeta{
		InstanceID: "i-py",
		LocalIPv4:  "127.0.0.1",
		AMIID:      "ami-py",
	})
	getStatus(t, client, base, "/latest/meta-data/iam/security-credentials/AppRole", token, http.StatusNotFound)
	if got := getBody(t, client, base, "/latest/meta-data/instance-id", token, http.StatusOK); got != "i-py" {
		t.Fatalf("instance-id after role clear %q", got)
	}

	expiring, _ := putToken(t, client, base, "1")
	time.Sleep(2 * time.Second)
	getStatus(t, client, base, "/latest/meta-data/instance-id", expiring, http.StatusUnauthorized)
	fresh, freshTTL := putToken(t, client, base, "30")
	if freshTTL != "30" {
		t.Fatalf("fresh ttl %q", freshTTL)
	}
	if got := getBody(t, client, base, "/latest/meta-data/instance-id", fresh, http.StatusOK); got != "i-py" {
		t.Fatalf("instance-id after refresh %q", got)
	}
}

func writeIMDSMeta(t *testing.T, root, ip string, meta EC2IMDSMeta) {
	t.Helper()
	body, err := ec2IMDSMetaFileJSON(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ip+".json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func startEC2IMDSPython(t *testing.T, py, root string) (string, *bytes.Buffer) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "noctaxris-ec2-imds.py")
	src := ec2IMDSHandlerPython(filepath.ToSlash(root), port, "127.0.0.1")
	if err := os.WriteFile(script, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, script)
	stderr := &bytes.Buffer{}
	cmd.Stderr = stderr
	cmd.Stdout = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatalf("python start: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	probe := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(8 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		req, err := http.NewRequest(http.MethodPut, base+"/latest/api/token", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := probe.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusBadRequest {
				return base, stderr
			}
			lastErr = fmt.Errorf("status %d stderr=%s", resp.StatusCode, stderr.String())
		} else {
			lastErr = err
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("handler did not start: %v stderr=%s", lastErr, stderr.String())
	return "", nil
}

func putToken(t *testing.T, client *http.Client, base, ttl string) (string, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, base+"/latest/api/token", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ttl != "" {
		req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", ttl)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT ttl %q status %d", ttl, resp.StatusCode)
	}
	return string(body), resp.Header.Get("X-aws-ec2-metadata-token-ttl-seconds")
}

func putStatus(t *testing.T, client *http.Client, base, ttl string, want int) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, base+"/latest/api/token", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ttl != "" {
		req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", ttl)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("PUT ttl %q status %d want %d", ttl, resp.StatusCode, want)
	}
}

func getBody(t *testing.T, client *http.Client, base, path, token string, want int) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("X-aws-ec2-metadata-token", token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("GET %s status %d want %d", path, resp.StatusCode, want)
	}
	return string(body)
}

func getStatus(t *testing.T, client *http.Client, base, path, token string, want int) {
	t.Helper()
	got := getBody(t, client, base, path, token, want)
	if want == http.StatusOK && got == "" && path != "/latest/meta-data/iam/security-credentials" {
		t.Fatalf("GET %s empty body", path)
	}
}
