package compute

import (
	"strconv"
	"testing"

	"github.com/moby/moby/api/types/network"
)

func TestEC2PortPublishDefaultOff(t *testing.T) {
	t.Setenv(EnvEC2PortPublish, "")
	t.Setenv(EnvEC2PortPublishPorts, "8080")
	hc := ec2TaskHostConfig(128, nil)
	if hc.PortBindings != nil && len(hc.PortBindings) > 0 {
		t.Fatalf("PortBindings must be empty by default, got %#v", hc.PortBindings)
	}
}

func TestEC2PortPublishOptIn(t *testing.T) {
	t.Setenv(EnvEC2PortPublish, "1")
	t.Setenv(EnvEC2PortPublishPorts, "8080, 9255,bad,0")
	hc := ec2TaskHostConfig(128, nil)
	for _, port := range []int{8080, 9255} {
		p, err := network.ParsePort(strconv.Itoa(port) + "/tcp")
		if err != nil {
			t.Fatal(err)
		}
		bindings := hc.PortBindings[p]
		if len(bindings) != 1 || bindings[0].HostPort != strconv.Itoa(port) {
			t.Fatalf("port %d PortBindings=%#v", port, hc.PortBindings)
		}
		if bindings[0].HostIP.IsValid() {
			t.Fatalf("port %d HostIP=%v want empty (engine eth0)", port, bindings[0].HostIP)
		}
	}
	if len(hc.PortBindings) != 2 {
		t.Fatalf("PortBindings=%#v want exactly two entries", hc.PortBindings)
	}
}

func TestEC2PortPublishIgnoresEmptyPortList(t *testing.T) {
	t.Setenv(EnvEC2PortPublish, "1")
	t.Setenv(EnvEC2PortPublishPorts, "")
	hc := ec2TaskHostConfig(128, nil)
	if hc.PortBindings != nil && len(hc.PortBindings) > 0 {
		t.Fatalf("PortBindings=%#v want empty when no ports are listed", hc.PortBindings)
	}
}
