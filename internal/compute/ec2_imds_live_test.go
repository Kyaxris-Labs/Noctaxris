package compute_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris/internal/compute"
)

func TestEnsureEC2IMDSMirrorLiveSkipsWithoutEngine(t *testing.T) {
	host := strings.TrimSpace(os.Getenv("NOCTAXRIS_DOCKER_HOST"))
	if host == "" {
		t.Skip("NOCTAXRIS_DOCKER_HOST unset; skip ec2 imds live test")
	}
	certPath := strings.TrimSpace(os.Getenv("NOCTAXRIS_DOCKER_CERT_PATH"))
	cli, err := compute.NewClient(host, certPath, "127.0.0.1:4566")
	if err != nil {
		t.Skipf("compute client unavailable: %v", err)
	}
	defer cli.Close()
	ctx := context.Background()

	started, err := cli.StartEC2Instance(ctx, compute.EC2RunOpts{
		ImageURI:           "public.ecr.aws/docker/library/alpine:3.20",
		InstanceID:         "i-labuserdata01",
		AMIID:              "ami-alpine",
		UserData:           "#!/bin/sh\ntouch /tmp/noctaxris-userdata-ok\n",
		IamInstanceProfile: "LabEC2Role",
		RoleSession: compute.EC2IMDSRoleSession{
			AccessKeyID:     "ASIALIVEIMDS01",
			SecretAccessKey: "live-imds-secret",
			Token:           "live-imds-token",
			Expiration:      "2030-01-01T00:00:00Z",
			LastUpdated:     "2030-01-01T00:00:00Z",
		},
	})
	if err != nil {
		t.Fatalf("StartEC2Instance: %v", err)
	}
	t.Cleanup(func() {
		_ = cli.TerminateEC2Instance(context.Background(), started.ContainerID)
	})
	if started.PrivateIP == "" {
		t.Fatal("expected private IP on noctaxris-ec2")
	}
	if started.UserDataErr != nil {
		t.Fatalf("UserData: %v", started.UserDataErr)
	}
	if started.IMDSErr != nil {
		t.Fatalf("IMDS: %v", started.IMDSErr)
	}

	check, err := cli.Exec(ctx, compute.ExecOpts{
		ContainerID: started.ContainerID,
		Cmd: []string{"/bin/sh", "-c",
			"test -f /tmp/noctaxris-userdata-ok && " +
				"EP=\"$AWS_EC2_METADATA_SERVICE_ENDPOINT\" && " +
				"HP=${EP#http://} && HOST=${HP%%:*} && PORT=${HP##*:} && " +
				"if wget -qO- \"$EP/latest/meta-data/instance-id\"; then echo expected-401 >&2; exit 1; fi && " +
				"RESP=$(printf 'PUT /latest/api/token HTTP/1.0\\r\\nHost: %s\\r\\nX-aws-ec2-metadata-token-ttl-seconds: 60\\r\\n\\r\\n' \"$HOST\" | nc -w 3 \"$HOST\" \"$PORT\") && " +
				"TOKEN=$(printf '%s\\n' \"$RESP\" | tail -n 1 | sed 's/[[:space:]]*$//') && " +
				"test -n \"$TOKEN\" && " +
				"wget -qO- --header=\"X-aws-ec2-metadata-token: $TOKEN\" \"$EP/latest/meta-data/instance-id\" && " +
				"printf '\\n' && " +
				"wget -qO- --header=\"X-aws-ec2-metadata-token: $TOKEN\" \"$EP/latest/meta-data/iam/security-credentials/LabEC2Role\"",
		},
	})
	if err != nil {
		t.Fatalf("exec check: %v", err)
	}
	if check.ExitCode != 0 {
		t.Fatalf("check exit %d stderr=%s stdout=%s", check.ExitCode, check.Stderr, check.Stdout)
	}
	if !strings.Contains(check.Stdout, "i-labuserdata01") {
		t.Fatalf("imds instance-id=%q", check.Stdout)
	}
	if !strings.Contains(check.Stdout, "ASIALIVEIMDS01") || !strings.Contains(check.Stdout, `"Code":"Success"`) {
		t.Fatal("imds credential document missing access key or Code")
	}
}
