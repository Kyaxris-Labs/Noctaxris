package compute

import (
	"os"
	"strconv"
	"strings"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
)

// EnvNestedPortPublish gates engine-side PortBindings for nested data containers.
// Default is off. Set to "1" (or use docker/compose.lab-nested-ports.yaml) so
// StartDataPlane maps the container listen port onto the DinD host (noctaxris-engine).
// Operator loopback reachability still requires the Compose overlay publishing those
// engine ports to 127.0.0.1; a plain ports: map on the API service cannot reach DinD.
const EnvNestedPortPublish = "NOCTAXRIS_NESTED_PORT_PUBLISH"

// EnvBrokerPortPublish gates engine-side PortBindings for shared broker containers
// (MSK/Kafka and MQTT) when blanket NOCTAXRIS_NESTED_PORT_PUBLISH is off.
const EnvBrokerPortPublish = "NOCTAXRIS_BROKER_PORT_PUBLISH"

// nestedPortPublishEnabled reports whether nested data containers may bind ports
// on the DinD engine host. Default false.
func nestedPortPublishEnabled() bool {
	v := strings.TrimSpace(os.Getenv(EnvNestedPortPublish))
	return v == "1" || strings.EqualFold(v, "true")
}

// BrokerPortPublishReady reports whether shared MSK/MQTT engine PortBindings are allowed.
func BrokerPortPublishReady() bool {
	return nestedPortPublishEnabled() || brokerPortPublishEnabled()
}

// brokerPortPublishEnabled reports whether shared MSK/MQTT containers may bind
// broker ports on the DinD engine when blanket nested publish is off. Default false.
func brokerPortPublishEnabled() bool {
	v := strings.TrimSpace(os.Getenv(EnvBrokerPortPublish))
	return v == "1" || strings.EqualFold(v, "true")
}

// dataPlanePortPublishEnabled reports whether StartDataPlane should apply engine
// PortBindings for the given kind and container port.
func dataPlanePortPublishEnabled(kind DataKind, containerPort int) bool {
	if containerPort <= 0 {
		return false
	}
	if nestedPortPublishEnabled() {
		return true
	}
	if !brokerPortPublishEnabled() {
		return false
	}
	return kind == DataKindMSK || kind == DataKindMQTT
}

// dataPlaneExposedPorts returns ExposedPorts when port publish is enabled for kind.
// Empty when disabled or containerPort is non-positive.
func dataPlaneExposedPorts(containerPort int, kind DataKind) network.PortSet {
	if !dataPlanePortPublishEnabled(kind, containerPort) {
		return nil
	}
	p, err := network.ParsePort(strconv.Itoa(containerPort) + "/tcp")
	if err != nil {
		return nil
	}
	return network.PortSet{p: struct{}{}}
}

// EnvEC2PortPublish maps nested EC2 container ports onto the DinD engine host.
// Off by default. Set this and a matching Compose engine port forward when
// another container on the engine network must reach a nested instance.
const EnvEC2PortPublish = "NOCTAXRIS_EC2_PORT_PUBLISH"

// ec2PortPublishEnabled reports whether nested EC2 containers may bind ports on
// the DinD engine. Default false.
func ec2PortPublishEnabled() bool {
	v := strings.TrimSpace(os.Getenv(EnvEC2PortPublish))
	return v == "1" || strings.EqualFold(v, "true")
}

// ec2PortPublishPorts parses the comma-separated container ports to publish.
// Empty or invalid entries are ignored.
func ec2PortPublishPorts() []int {
	if !ec2PortPublishEnabled() {
		return nil
	}
	raw := strings.TrimSpace(os.Getenv(EnvEC2PortPublishPorts))
	if raw == "" {
		return nil
	}
	var out []int
	for _, part := range strings.Split(raw, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n <= 0 || n > 65535 {
			continue
		}
		out = append(out, n)
	}
	return out
}

// EnvEC2PortPublishPorts lists the nested EC2 container ports to publish.
const EnvEC2PortPublishPorts = "NOCTAXRIS_EC2_PORT_PUBLISH_PORTS"

// applyEC2PortPublish sets PortBindings on an EC2 host config when the opt-in
// gate is on. HostIP stays empty so the binding lands on the DinD engine eth0,
// the same shape the data-plane publish uses.
func applyEC2PortPublish(hc *container.HostConfig) {
	if hc == nil {
		return
	}
	ports := ec2PortPublishPorts()
	if len(ports) == 0 {
		return
	}
	bindings := network.PortMap{}
	for _, port := range ports {
		p, err := network.ParsePort(strconv.Itoa(port) + "/tcp")
		if err != nil {
			continue
		}
		bindings[p] = []network.PortBinding{{HostPort: strconv.Itoa(port)}}
	}
	if len(bindings) > 0 {
		hc.PortBindings = bindings
	}
}

// applyDataPlanePortPublish sets PortBindings on hc when the opt-in gate is on.
// HostIP is left empty so the binding is reachable on the DinD engine's eth0
// (required for Compose to forward noctaxris-engine published ports). Operator
// loopback restriction is enforced by the Compose overlay (127.0.0.1:…), not here.
func applyDataPlanePortPublish(hc *container.HostConfig, containerPort int, kind DataKind) {
	if hc == nil || !dataPlanePortPublishEnabled(kind, containerPort) {
		return
	}
	p, err := network.ParsePort(strconv.Itoa(containerPort) + "/tcp")
	if err != nil {
		return
	}
	hc.PortBindings = network.PortMap{
		p: []network.PortBinding{{
			HostPort: strconv.Itoa(containerPort),
		}},
	}
}
