package server

import (
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func cognitoRegion(verified *authn.Verified) string {
	if verified != nil && verified.Region != "" {
		return verified.Region
	}
	return store.DefaultCognitoRegion
}

// cognitoPoolResource returns the user-pool ARN when poolID is known; otherwise "*".
func cognitoPoolResource(verified *authn.Verified, poolID string) string {
	poolID = strings.TrimSpace(poolID)
	if verified == nil || poolID == "" {
		return "*"
	}
	return store.CognitoPoolARN(cognitoRegion(verified), verified.AccountID, poolID)
}

// cognitoUserResource returns the resource ARN for user-level admin actions.
//
// Real cognito-idp defines only the userpool resource type. AdminGetUser,
// AdminCreateUser, AdminDeleteUser, AdminDisableUser and
// AdminSetUserPassword all authorize against the pool ARN; there is no
// per-user resource, so a policy cannot scope these actions to one username.
// See https://docs.aws.amazon.com/service-authorization/latest/reference/list_cognito-idp.html
func cognitoUserResource(verified *authn.Verified, poolID, username string) string {
	return cognitoPoolResource(verified, poolID)
}
