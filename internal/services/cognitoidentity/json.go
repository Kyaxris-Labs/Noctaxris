package cognitoidentity

import (
	"encoding/json"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func poolObject(p store.CognitoIdentityPool) map[string]any {
	obj := map[string]any{
		"IdentityPoolId":                 p.IdentityPoolID,
		"IdentityPoolName":               p.Name,
		"AllowUnauthenticatedIdentities": p.AllowUnauth,
	}
	if len(p.Providers) > 0 {
		items := make([]map[string]any, 0, len(p.Providers))
		for _, provider := range p.Providers {
			item := map[string]any{"ProviderName": provider.ProviderName}
			if provider.ClientID != "" {
				item["ClientId"] = provider.ClientID
			}
			items = append(items, item)
		}
		obj["CognitoIdentityProviders"] = items
	}
	return obj
}

// CreateIdentityPoolJSON builds a CreateIdentityPool response.
func CreateIdentityPoolJSON(p store.CognitoIdentityPool) ([]byte, error) {
	return json.Marshal(poolObject(p))
}

// DescribeIdentityPoolJSON builds a DescribeIdentityPool response.
func DescribeIdentityPoolJSON(p store.CognitoIdentityPool) ([]byte, error) {
	return CreateIdentityPoolJSON(p)
}

// ListIdentityPoolsJSON builds a ListIdentityPools response.
func ListIdentityPoolsJSON(pools []store.CognitoIdentityPool, nextToken string) ([]byte, error) {
	items := make([]map[string]any, 0, len(pools))
	for _, p := range pools {
		items = append(items, map[string]any{
			"IdentityPoolId":   p.IdentityPoolID,
			"IdentityPoolName": p.Name,
		})
	}
	out := map[string]any{"IdentityPools": items}
	if nextToken != "" {
		out["NextToken"] = nextToken
	}
	return json.Marshal(out)
}

// DeleteIdentityPoolJSON is an empty OK body.
func DeleteIdentityPoolJSON() ([]byte, error) { return []byte(`{}`), nil }

// SetIdentityPoolRolesJSON is an empty OK body.
func SetIdentityPoolRolesJSON() ([]byte, error) { return []byte(`{}`), nil }

// GetIdentityPoolRolesJSON builds a GetIdentityPoolRoles response.
func GetIdentityPoolRolesJSON(p store.CognitoIdentityPool) ([]byte, error) {
	roles := map[string]string{}
	if p.AuthRoleARN != "" {
		roles["authenticated"] = p.AuthRoleARN
	}
	if p.UnauthRoleARN != "" {
		roles["unauthenticated"] = p.UnauthRoleARN
	}
	return json.Marshal(map[string]any{
		"IdentityPoolId": p.IdentityPoolID,
		"Roles":          roles,
	})
}

// GetIDJSON builds a GetId response.
func GetIDJSON(identityID string) ([]byte, error) {
	return json.Marshal(map[string]any{"IdentityId": identityID})
}

// Credentials is a temporary key set returned by GetCredentialsForIdentity.
type Credentials struct {
	IdentityID   string
	AccessKeyID  string
	SecretKey    string
	SessionToken string
	Expiration   time.Time
}

// GetCredentialsForIdentityJSON builds a GetCredentialsForIdentity response.
func GetCredentialsForIdentityJSON(c Credentials) ([]byte, error) {
	return json.Marshal(map[string]any{
		"IdentityId": c.IdentityID,
		"Credentials": map[string]any{
			"AccessKeyId":  c.AccessKeyID,
			"SecretKey":    c.SecretKey,
			"SessionToken": c.SessionToken,
			"Expiration":   float64(c.Expiration.UTC().Unix()),
		},
	})
}
