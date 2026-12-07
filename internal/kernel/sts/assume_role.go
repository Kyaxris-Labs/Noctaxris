package sts

import (
	"encoding/xml"
	"fmt"
	"time"
)

// AssumeRoleResult holds fields for an AssumeRole XML response.
// Subject, Audience, and Provider are set for web identity and SAML.
// Provider is the OIDC issuer. Issuer is the SAML issuer.
type AssumeRoleResult struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
	AssumedRoleARN  string
	AssumedRoleID   string
	RequestID       string
	Subject         string
	Audience        string
	Provider        string
	Issuer          string
	SubjectType     string
}

type assumeRoleResponse struct {
	XMLName          xml.Name `xml:"AssumeRoleResponse"`
	XMLNS            string   `xml:"xmlns,attr"`
	AssumeRoleResult struct {
		Credentials struct {
			AccessKeyId     string `xml:"AccessKeyId"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			SessionToken    string `xml:"SessionToken"`
			Expiration      string `xml:"Expiration"`
		} `xml:"Credentials"`
		AssumedRoleUser struct {
			AssumedRoleId string `xml:"AssumedRoleId"`
			Arn           string `xml:"Arn"`
		} `xml:"AssumedRoleUser"`
	} `xml:"AssumeRoleResult"`
	ResponseMetadata struct {
		RequestId string `xml:"RequestId"`
	} `xml:"ResponseMetadata"`
}

// AssumeRoleXML builds an AWS CLI-compatible AssumeRole XML body.
func AssumeRoleXML(r AssumeRoleResult) ([]byte, error) {
	resp := assumeRoleResponse{XMLNS: stsXMLNS}
	resp.AssumeRoleResult.Credentials.AccessKeyId = r.AccessKeyID
	resp.AssumeRoleResult.Credentials.SecretAccessKey = r.SecretAccessKey
	resp.AssumeRoleResult.Credentials.SessionToken = r.SessionToken
	resp.AssumeRoleResult.Credentials.Expiration = r.Expiration.UTC().Format(time.RFC3339)
	resp.AssumeRoleResult.AssumedRoleUser.Arn = r.AssumedRoleARN
	resp.AssumeRoleResult.AssumedRoleUser.AssumedRoleId = r.AssumedRoleID
	resp.ResponseMetadata.RequestId = r.RequestID

	out, err := xml.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("marshal AssumeRole response: %w", err)
	}
	return out, nil
}

// assumeRoleWithWebIdentityResponse mirrors assumeRoleResponse with the
// operation-specific root element the SDKs parse. The CLI and the SDKs look for
// AssumeRoleWithWebIdentityResult, so sharing the AssumeRole element makes a
// successful call look like a parse failure.
type assumeRoleWithWebIdentityResponse struct {
	XMLName                         xml.Name `xml:"AssumeRoleWithWebIdentityResponse"`
	XMLNS                           string   `xml:"xmlns,attr"`
	AssumeRoleWithWebIdentityResult struct {
		Credentials struct {
			AccessKeyId     string `xml:"AccessKeyId"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			SessionToken    string `xml:"SessionToken"`
			Expiration      string `xml:"Expiration"`
		} `xml:"Credentials"`
		AssumedRoleUser struct {
			AssumedRoleId string `xml:"AssumedRoleId"`
			Arn           string `xml:"Arn"`
		} `xml:"AssumedRoleUser"`
		SubjectFromWebIdentityToken string `xml:"SubjectFromWebIdentityToken,omitempty"`
		Audience                    string `xml:"Audience,omitempty"`
		Provider                    string `xml:"Provider,omitempty"`
	} `xml:"AssumeRoleWithWebIdentityResult"`
	ResponseMetadata struct {
		RequestId string `xml:"RequestId"`
	} `xml:"ResponseMetadata"`
}

// AssumeRoleWithWebIdentityXML builds a web-identity AssumeRole XML body.
func AssumeRoleWithWebIdentityXML(r AssumeRoleResult) ([]byte, error) {
	resp := assumeRoleWithWebIdentityResponse{XMLNS: stsXMLNS}
	resp.AssumeRoleWithWebIdentityResult.Credentials.AccessKeyId = r.AccessKeyID
	resp.AssumeRoleWithWebIdentityResult.Credentials.SecretAccessKey = r.SecretAccessKey
	resp.AssumeRoleWithWebIdentityResult.Credentials.SessionToken = r.SessionToken
	resp.AssumeRoleWithWebIdentityResult.Credentials.Expiration = r.Expiration.UTC().Format(time.RFC3339)
	resp.AssumeRoleWithWebIdentityResult.AssumedRoleUser.Arn = r.AssumedRoleARN
	resp.AssumeRoleWithWebIdentityResult.AssumedRoleUser.AssumedRoleId = r.AssumedRoleID
	resp.AssumeRoleWithWebIdentityResult.SubjectFromWebIdentityToken = r.Subject
	resp.AssumeRoleWithWebIdentityResult.Audience = r.Audience
	resp.AssumeRoleWithWebIdentityResult.Provider = r.Provider
	resp.ResponseMetadata.RequestId = r.RequestID

	out, err := xml.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("marshal AssumeRoleWithWebIdentity response: %w", err)
	}
	return out, nil
}

// assumeRoleWithSAMLResponse uses the result element the CLI and SDKs parse
// for AssumeRoleWithSAML. Sharing AssumeRoleResult makes a successful call
// look like a parse failure.
type assumeRoleWithSAMLResponse struct {
	XMLName                  xml.Name `xml:"AssumeRoleWithSAMLResponse"`
	XMLNS                    string   `xml:"xmlns,attr"`
	AssumeRoleWithSAMLResult struct {
		Credentials struct {
			AccessKeyId     string `xml:"AccessKeyId"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			SessionToken    string `xml:"SessionToken"`
			Expiration      string `xml:"Expiration"`
		} `xml:"Credentials"`
		AssumedRoleUser struct {
			AssumedRoleId string `xml:"AssumedRoleId"`
			Arn           string `xml:"Arn"`
		} `xml:"AssumedRoleUser"`
		Issuer      string `xml:"Issuer,omitempty"`
		Audience    string `xml:"Audience,omitempty"`
		Subject     string `xml:"Subject,omitempty"`
		SubjectType string `xml:"SubjectType,omitempty"`
	} `xml:"AssumeRoleWithSAMLResult"`
	ResponseMetadata struct {
		RequestId string `xml:"RequestId"`
	} `xml:"ResponseMetadata"`
}

// AssumeRoleWithSAMLXML builds an AssumeRoleWithSAML XML body.
func AssumeRoleWithSAMLXML(r AssumeRoleResult) ([]byte, error) {
	resp := assumeRoleWithSAMLResponse{XMLNS: stsXMLNS}
	resp.AssumeRoleWithSAMLResult.Credentials.AccessKeyId = r.AccessKeyID
	resp.AssumeRoleWithSAMLResult.Credentials.SecretAccessKey = r.SecretAccessKey
	resp.AssumeRoleWithSAMLResult.Credentials.SessionToken = r.SessionToken
	resp.AssumeRoleWithSAMLResult.Credentials.Expiration = r.Expiration.UTC().Format(time.RFC3339)
	resp.AssumeRoleWithSAMLResult.AssumedRoleUser.Arn = r.AssumedRoleARN
	resp.AssumeRoleWithSAMLResult.AssumedRoleUser.AssumedRoleId = r.AssumedRoleID
	resp.AssumeRoleWithSAMLResult.Issuer = r.Issuer
	resp.AssumeRoleWithSAMLResult.Audience = r.Audience
	resp.AssumeRoleWithSAMLResult.Subject = r.Subject
	resp.AssumeRoleWithSAMLResult.SubjectType = r.SubjectType
	resp.ResponseMetadata.RequestId = r.RequestID

	out, err := xml.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("marshal AssumeRoleWithSAML response: %w", err)
	}
	return out, nil
}

// ParseRoleARN extracts account id and role name from an IAM role ARN.
func ParseRoleARN(roleARN string) (accountID, roleName string, ok bool) {
	const prefix = "arn:aws:iam::"
	if len(roleARN) < len(prefix)+15 {
		return "", "", false
	}
	if roleARN[:len(prefix)] != prefix {
		return "", "", false
	}
	rest := roleARN[len(prefix):]
	// ACCOUNT:role/NAME
	var account string
	for i := 0; i < len(rest); i++ {
		if rest[i] == ':' {
			account = rest[:i]
			rest = rest[i+1:]
			break
		}
	}
	if len(account) != 12 || len(rest) < 6 || rest[:5] != "role/" {
		return "", "", false
	}
	return account, rest[5:], true
}
