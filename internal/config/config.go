package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris/internal/compute"
	"github.com/Kyaxris-Labs/Noctaxris/internal/validate"
)

// EnvCognitoInsecureCodes restores Cognito lab stub confirmation codes when set to 1/true.
const EnvCognitoInsecureCodes = "NOCTAXRIS_COGNITO_INSECURE_CODES"

// EnvSharedKafka enables the shared DinD Redpanda singleton for MSK (strict bool; default off).
const EnvSharedKafka = "NOCTAXRIS_SHARED_KAFKA"

// EnvSharedMQTT enables the shared DinD Mosquitto singleton for IoT MQTT (strict bool; default off).
const EnvSharedMQTT = "NOCTAXRIS_SHARED_MQTT"

// EnvStripProduct replaces product-branded probe paths and lab cert Organization
// strings with generic lab labels when set to 1/true (NOCTAXRIS_STRIP_PRODUCT).
const EnvStripProduct = "NOCTAXRIS_STRIP_PRODUCT"

const (
	productHealthPath  = "/_noctaxris/health"
	productReadyPath   = "/_noctaxris/ready"
	productVersionPath = "/_noctaxris/version"
	labHealthPath      = "/_lab/health"
	labReadyPath       = "/_lab/ready"
	labVersionPath     = "/_lab/version"
)

type Config struct {
	ListenAddr          string
	DataRoot            string
	MasterKeyPath       string
	TLSCertFile         string
	TLSKeyFile          string
	RootAccessKeyID     string
	RootSecretAccessKey string
	AccountID           string
	// DockerHost is the nested engine endpoint (NOCTAXRIS_DOCKER_HOST).
	// Empty disables compute (unit tests / no DinD).
	DockerHost string
	// DockerTLSCertPath is the directory with ca.pem, cert.pem, key.pem for engine TLS.
	DockerTLSCertPath string
	// ComputeRuntime is dind (default). Only nested DinD is supported (NOCTAXRIS_COMPUTE_RUNTIME).
	ComputeRuntime string
	// LambdaEndpointURL is injected into nested functions as AWS_ENDPOINT_URL.
	// Defaults empty; Compose sets http://host.docker.internal:4566.
	LambdaEndpointURL string
	// Optional IdP bootstrap for STS federation (fail-closed when unset).
	SAMLIdPMetadataPath string
	SAMLIdPName         string
	// OIDCIssuerEnable serves an in-process OIDC issuer
	// (NOCTAXRIS_OIDC_ISSUER_ENABLE=1 or true). Default false: routes are not registered.
	OIDCIssuerEnable bool
	// OIDCIssuerURL is the issuer URL. With OIDCClientID it seeds an IAM OIDC provider.
	// When OIDCIssuerEnable is set, this URL is the in-process issuer and is required.
	OIDCIssuerURL string
	OIDCClientID  string
	// OIDCCIMint allows an unsigned POST to the issuer token path
	// (NOCTAXRIS_OIDC_CI_MINT=1 or true). Default false. The signed root mint is unchanged.
	// The unsigned call can only issue OIDCCISub and OIDCCIAud.
	OIDCCIMint bool
	OIDCCISub  string
	OIDCCIAud  string
	// HTTPAPIAllowSetCookie permits Set-Cookie on HTTP API Lambda proxy responses
	// (NOCTAXRIS_HTTP_API_ALLOW_SET_COOKIE=1). Default strips Set-Cookie.
	HTTPAPIAllowSetCookie bool
	// FunctionURLCORSOrigins is a comma-separated allowlist for Function URL AuthType NONE
	// (NOCTAXRIS_FUNCTION_URL_CORS_ORIGINS). Empty keeps lab default Access-Control-Allow-Origin: *.
	FunctionURLCORSOrigins []string
	// AllowAnonymousS3 enables the unsigned GetObject/HeadObject gate
	// (NOCTAXRIS_ALLOW_ANONYMOUS_S3=1). Still requires public bucket policy or
	// object canned ACL public-read per object. Default false.
	AllowAnonymousS3 bool
	// CloudTrailInject enables the lab-only cloudtrail:InjectEvents action
	// (NOCTAXRIS_CLOUDTRAIL_INJECT=1). Default false (AccessDenied when off).
	CloudTrailInject bool
	// CloudTrailTrustXFF uses the first X-Forwarded-For hop for audit
	// sourceIPAddress when the TCP peer is in TrustedProxies
	// (NOCTAXRIS_CLOUDTRAIL_TRUST_XFF=1). Default false uses TCP RemoteAddr.
	// Authz aws:SourceIp always stays the peer address.
	CloudTrailTrustXFF bool
	// TrustedProxies are CIDRs whose peers may supply X-Forwarded-For for
	// WAFv2 SourceIP and (with CloudTrailTrustXFF) audit sourceIPAddress.
	// Empty (default): ignore XFF for those paths.
	TrustedProxies []*net.IPNet
	// CloudTrailGzip gzip-compresses trail S3 delivery objects when
	// NOCTAXRIS_CLOUDTRAIL_GZIP=1. Default false.
	CloudTrailGzip bool
	// GuardDutyInject enables the lab-only guardduty:InjectFindings action
	// (NOCTAXRIS_GUARDDUTY_INJECT=1). Default false (AccessDenied when off).
	GuardDutyInject bool
	// MacieInject enables the lab-only macie2:InjectFindings action
	// (NOCTAXRIS_MACIE_INJECT=1). Default false (AccessDenied when off).
	MacieInject bool
	// VPCFlowInject enables the lab-only ec2:InjectFlowLogs action
	// (NOCTAXRIS_VPCFLOW_INJECT=1). Default false (AccessDenied when off).
	VPCFlowInject bool
	// Route53QueryLogInject enables the lab-only route53:InjectQueryLogs action
	// (NOCTAXRIS_ROUTE53_QUERY_LOG_INJECT=1). Default false (AccessDenied when off).
	Route53QueryLogInject bool
	// LabForensics enables NoctaxrisLab clock and bulk-seed APIs
	// (NOCTAXRIS_LAB_FORENSICS=1). Default false (AccessDenied when off).
	LabForensics bool
	// LabStandalone enables POST /_noctaxris/lab/accounts:seedStandalone
	// (NOCTAXRIS_LAB_STANDALONE=1). Default false: the path is not registered.
	LabStandalone bool
	// SSMLocalExec runs Run Command scripts as local processes when an
	// instance has no nested container (NOCTAXRIS_SSM_LOCAL_EXEC=1). Default
	// false keeps the nested-container requirement and the failure closed.
	SSMLocalExec bool
	// PublicURL pins the scheme and host advertised in short-lived blob URLs
	// (NOCTAXRIS_PUBLIC_URL, for example http://lab.local:4566). Empty follows
	// the request Host, falling back to the listen address.
	PublicURL string
	// CognitoInsecureCodes restores fixed confirmation code 123456 and
	// any-non-empty ConfirmSignUp (NOCTAXRIS_COGNITO_INSECURE_CODES=1).
	// Default false: high-entropy single-use codes with expiry.
	CognitoInsecureCodes bool
	// SharedKafka starts the shared noctaxris-lab-kafka Redpanda singleton (NOCTAXRIS_SHARED_KAFKA).
	SharedKafka bool
	// SharedMQTT starts the shared noctaxris-lab-mqtt Mosquitto singleton (NOCTAXRIS_SHARED_MQTT).
	SharedMQTT bool
	// StripProduct serves /_lab/health|ready|version instead of /_noctaxris/*
	// and uses Organization "Lab" on ACM/IoT lab certificates (NOCTAXRIS_STRIP_PRODUCT).
	StripProduct bool
	// IoTEndpointHost is the hostname prefix for DescribeEndpoint addresses
	// (NOCTAXRIS_IOT_ENDPOINT_HOST). Empty uses 127.0.0.1 and does not require
	// the credentials GET SNI to equal that loopback host. A non-loopback
	// hostname produces distinct data, jobs, and credentials names and still
	// requires TLS SNI to match credentials.iot.<host>.
	IoTEndpointHost string
	// IoTTLSListen is the dedicated device-HTTP / credentials TLS bind
	// (NOCTAXRIS_IOT_TLS_LISTEN). Empty leaves device mTLS on the main listener
	// only when NOCTAXRIS_TLS_CERT/KEY are set. Compose uses 0.0.0.0:8443.
	IoTTLSListen string
}

func LoadFromEnv() (Config, error) {
	cfg := Config{
		ListenAddr:          getenv("NOCTAXRIS_LISTEN", "127.0.0.1:4566"),
		DataRoot:            getenv("NOCTAXRIS_DATA_ROOT", "/var/lib/noctaxris"),
		MasterKeyPath:       getenv("NOCTAXRIS_MASTER_KEY_FILE", ""),
		TLSCertFile:         getenv("NOCTAXRIS_TLS_CERT", ""),
		TLSKeyFile:          getenv("NOCTAXRIS_TLS_KEY", ""),
		RootAccessKeyID:     getenv("NOCTAXRIS_ROOT_ACCESS_KEY_ID", ""),
		RootSecretAccessKey: getenv("NOCTAXRIS_ROOT_SECRET_ACCESS_KEY", ""),
		AccountID:           getenv("NOCTAXRIS_ACCOUNT_ID", "000000000001"),
		DockerHost:          getenv("NOCTAXRIS_DOCKER_HOST", ""),
		DockerTLSCertPath:   getenv("NOCTAXRIS_DOCKER_CERT_PATH", ""),
		ComputeRuntime:      getenv("NOCTAXRIS_COMPUTE_RUNTIME", ""),
		LambdaEndpointURL:   getenv("NOCTAXRIS_LAMBDA_ENDPOINT_URL", ""),
		SAMLIdPMetadataPath: getenv("NOCTAXRIS_SAML_IDP_METADATA", ""),
		SAMLIdPName:         getenv("NOCTAXRIS_SAML_IDP_NAME", "default"),
		SSMLocalExec:        envTruthy("NOCTAXRIS_SSM_LOCAL_EXEC"),
		PublicURL:           strings.TrimSpace(getenv("NOCTAXRIS_PUBLIC_URL", "")),
		OIDCIssuerEnable:    envTruthy("NOCTAXRIS_OIDC_ISSUER_ENABLE"),
		OIDCIssuerURL:       getenv("NOCTAXRIS_OIDC_ISSUER_URL", ""),
		OIDCClientID:        getenv("NOCTAXRIS_OIDC_CLIENT_ID", ""),
		OIDCCIMint:          envTruthy("NOCTAXRIS_OIDC_CI_MINT"),
		OIDCCISub:           getenv("NOCTAXRIS_OIDC_CI_SUB", ""),
		OIDCCIAud:           getenv("NOCTAXRIS_OIDC_CI_AUD", ""),
		HTTPAPIAllowSetCookie: strings.EqualFold(os.Getenv("NOCTAXRIS_HTTP_API_ALLOW_SET_COOKIE"), "1") ||
			strings.EqualFold(os.Getenv("NOCTAXRIS_HTTP_API_ALLOW_SET_COOKIE"), "true"),
		FunctionURLCORSOrigins: splitCSVEnv("NOCTAXRIS_FUNCTION_URL_CORS_ORIGINS"),
		AllowAnonymousS3: strings.EqualFold(os.Getenv(EnvAllowAnonymousS3), "1") ||
			strings.EqualFold(os.Getenv(EnvAllowAnonymousS3), "true"),
		CloudTrailInject:      envTruthy("NOCTAXRIS_CLOUDTRAIL_INJECT"),
		CloudTrailTrustXFF:    envTruthy("NOCTAXRIS_CLOUDTRAIL_TRUST_XFF"),
		CloudTrailGzip:        envTruthy("NOCTAXRIS_CLOUDTRAIL_GZIP"),
		GuardDutyInject:       envTruthy("NOCTAXRIS_GUARDDUTY_INJECT"),
		MacieInject:           envTruthy("NOCTAXRIS_MACIE_INJECT"),
		VPCFlowInject:         envTruthy("NOCTAXRIS_VPCFLOW_INJECT"),
		Route53QueryLogInject: envTruthy("NOCTAXRIS_ROUTE53_QUERY_LOG_INJECT"),
		LabForensics:          envTruthy("NOCTAXRIS_LAB_FORENSICS"),
		LabStandalone:         envTruthy("NOCTAXRIS_LAB_STANDALONE"),
		CognitoInsecureCodes:  envTruthy(EnvCognitoInsecureCodes),
		StripProduct:          envTruthy(EnvStripProduct),
	}

	sharedKafka, err := envStrictBool(EnvSharedKafka)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", EnvSharedKafka, err)
	}
	cfg.SharedKafka = sharedKafka

	sharedMQTT, err := envStrictBool(EnvSharedMQTT)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", EnvSharedMQTT, err)
	}
	cfg.SharedMQTT = sharedMQTT

	cfg.IoTEndpointHost = strings.TrimSpace(getenv("NOCTAXRIS_IOT_ENDPOINT_HOST", ""))
	cfg.IoTTLSListen = strings.TrimSpace(getenv("NOCTAXRIS_IOT_TLS_LISTEN", ""))

	proxies, err := ParseTrustedProxies(os.Getenv(EnvTrustedProxies))
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", EnvTrustedProxies, err)
	}
	cfg.TrustedProxies = proxies

	runtime, err := compute.ParseComputeRuntime(cfg.ComputeRuntime)
	if err != nil {
		return Config{}, fmt.Errorf("NOCTAXRIS_COMPUTE_RUNTIME: %w", err)
	}
	cfg.ComputeRuntime = runtime

	if err := validate.AccountID(cfg.AccountID); err != nil {
		return Config{}, fmt.Errorf("NOCTAXRIS_ACCOUNT_ID: %w", err)
	}
	if cfg.RootAccessKeyID != "" {
		if err := validate.AccessKeyID(cfg.RootAccessKeyID); err != nil {
			return Config{}, fmt.Errorf("NOCTAXRIS_ROOT_ACCESS_KEY_ID: %w", err)
		}
	}
	if cfg.OIDCIssuerEnable && strings.TrimSpace(cfg.OIDCIssuerURL) == "" {
		return Config{}, fmt.Errorf("NOCTAXRIS_OIDC_ISSUER_ENABLE requires NOCTAXRIS_OIDC_ISSUER_URL")
	}
	if cfg.OIDCIssuerURL != "" {
		var err error
		if cfg.OIDCIssuerEnable {
			err = validateOptInIssuerURL(cfg.OIDCIssuerURL)
		} else {
			err = validate.OIDCIssuerURL(cfg.OIDCIssuerURL)
		}
		if err != nil {
			return Config{}, fmt.Errorf("NOCTAXRIS_OIDC_ISSUER_URL: %w", err)
		}
	}
	if cfg.OIDCCIMint {
		if !cfg.OIDCIssuerEnable {
			return Config{}, fmt.Errorf("NOCTAXRIS_OIDC_CI_MINT requires NOCTAXRIS_OIDC_ISSUER_ENABLE")
		}
		if !validOIDCConfiguredClaim(cfg.OIDCCISub) || !validOIDCConfiguredClaim(cfg.OIDCCIAud) {
			return Config{}, fmt.Errorf("NOCTAXRIS_OIDC_CI_MINT requires NOCTAXRIS_OIDC_CI_SUB and NOCTAXRIS_OIDC_CI_AUD (1 to 128 characters from A-Za-z0-9_.:@/-)")
		}
	}
	// A URL without the in-process issuer still seeds an IAM provider, so the
	// client id is required. The in-process issuer may omit it. A set client
	// id is always checked.
	if strings.TrimSpace(cfg.OIDCClientID) != "" || (strings.TrimSpace(cfg.OIDCIssuerURL) != "" && !cfg.OIDCIssuerEnable) {
		if err := validate.OIDCClientID(cfg.OIDCClientID); err != nil {
			return Config{}, fmt.Errorf("NOCTAXRIS_OIDC_CLIENT_ID: %w", err)
		}
	}
	if cfg.SAMLIdPName != "" && cfg.SAMLIdPName != "default" {
		if err := validate.IAMName(cfg.SAMLIdPName); err != nil {
			return Config{}, fmt.Errorf("NOCTAXRIS_SAML_IDP_NAME: %w", err)
		}
	}
	if err := compute.ValidateDockerHost(cfg.DockerHost, cfg.DockerTLSCertPath); err != nil {
		return Config{}, err
	}
	if err := ValidateListenSecurity(cfg); err != nil {
		return Config{}, err
	}
	if err := ValidateIoTTLSListen(cfg); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func validateOptInIssuerURL(raw string) error {
	if err := validate.OIDCIssuerURL(raw); err != nil {
		return err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.User != nil {
		return fmt.Errorf("userinfo is not allowed")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("query and fragment are not allowed")
	}
	if strings.Contains(u.Path, "..") || strings.Contains(u.EscapedPath(), "..") {
		return fmt.Errorf("path must not contain ..")
	}
	return nil
}

func validOIDCConfiguredClaim(v string) bool {
	if len(v) < 1 || len(v) > 128 {
		return false
	}
	for _, r := range v {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '_' || r == '.' || r == ':' || r == '@' || r == '/' || r == '-':
		default:
			return false
		}
	}
	return true
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envTruthy(key string) bool {
	return strings.EqualFold(os.Getenv(key), "1") ||
		strings.EqualFold(os.Getenv(key), "true")
}

// StripProductFromEnv reports NOCTAXRIS_STRIP_PRODUCT without full LoadFromEnv
// (used by the distroless healthcheck binary path).
func StripProductFromEnv() bool {
	return envTruthy(EnvStripProduct)
}

// HealthPath is the open liveness probe path for this config.
func (c Config) HealthPath() string {
	if c.StripProduct {
		return labHealthPath
	}
	return productHealthPath
}

// ReadyPath is the open readiness probe path for this config.
func (c Config) ReadyPath() string {
	if c.StripProduct {
		return labReadyPath
	}
	return productReadyPath
}

// VersionPath is the open version probe path for this config.
func (c Config) VersionPath() string {
	if c.StripProduct {
		return labVersionPath
	}
	return productVersionPath
}

// LabCertificateOrganization is the X.509 Organization for ACM/IoT lab certs.
// NOCTAXRIS_LAB_CERT_ORG, when set, wins over the strip and default names.
func (c Config) LabCertificateOrganization() string {
	if v := strings.TrimSpace(os.Getenv("NOCTAXRIS_LAB_CERT_ORG")); v != "" {
		return v
	}
	if c.StripProduct {
		return "Lab"
	}
	return "Noctaxris Lab"
}

// envStrictBool parses unset/0/false/off as false and 1/true/on as true.
// Any other value fails closed.
func envStrictBool(key string) (bool, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return false, nil
	}
	switch strings.ToLower(v) {
	case "0", "false", "off":
		return false, nil
	case "1", "true", "on":
		return true, nil
	default:
		return false, fmt.Errorf("invalid boolean value %q", v)
	}
}

func splitCSVEnv(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
