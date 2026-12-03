package server_test

import (
	"strings"
	"testing"
	"time"
)

func TestCognitoAdminCreateUserAttributesRoundTrip(t *testing.T) {
	srv, _, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	pool := cognitoMustOK(t, handler, "CreateUserPool", map[string]any{"PoolName": "attrs-pool"}, now)
	up, _ := pool["UserPool"].(map[string]any)
	poolID, _ := up["Id"].(string)

	created := cognitoMustOK(t, handler, "AdminCreateUser", map[string]any{
		"UserPoolId":        poolID,
		"Username":          "alice",
		"TemporaryPassword": "TempPass1!",
		"UserAttributes": []any{
			map[string]any{"Name": "name", "Value": "Alice"},
			map[string]any{"Name": "custom:badge", "Value": "BADGE-4471"},
		},
	}, now)
	userObj, _ := created["User"].(map[string]any)
	if userObj["Username"] != "alice" {
		t.Fatalf("AdminCreateUser: %v", created)
	}
	if raw := mustMarshal(t, userObj); !strings.Contains(raw, "custom:badge") || !strings.Contains(raw, "BADGE-4471") {
		t.Fatalf("AdminCreateUser response missing attributes: %s", raw)
	}

	getUser := cognitoMustOK(t, handler, "AdminGetUser", map[string]any{
		"UserPoolId": poolID, "Username": "alice",
	}, now)
	if raw := mustMarshal(t, getUser); !strings.Contains(raw, "custom:badge") || !strings.Contains(raw, "BADGE-4471") {
		t.Fatalf("AdminGetUser missing attributes: %s", raw)
	}

	created2 := cognitoMustOK(t, handler, "AdminCreateUser", map[string]any{
		"UserPoolId":        poolID,
		"Username":          "bob",
		"TemporaryPassword": "TempPass1!",
		"UserAttributes": []any{
			map[string]any{"Name": "name", "Value": "Bob"},
			map[string]any{"Name": "custom:badge", "Value": "BADGE-1000"},
		},
	}, now)
	if created2 == nil {
		t.Fatalf("AdminCreateUser second user: %v", created2)
	}

	listUsers := cognitoMustOK(t, handler, "ListUsers", map[string]any{"UserPoolId": poolID}, now)
	raw := mustMarshal(t, listUsers)
	for _, want := range []string{"BADGE-4471", "BADGE-1000", "Alice", "Bob"} {
		if !strings.Contains(raw, want) {
			t.Fatalf("ListUsers missing %s: %s", want, raw)
		}
	}

	missingValue := mustJSONTarget(t, handler, "AWSCognitoIdentityProviderService.AdminCreateUser", "cognito-idp", map[string]any{
		"UserPoolId": poolID,
		"Username":   "bad-user",
		"UserAttributes": []any{
			map[string]any{"Name": "custom:badge", "Value": ""},
		},
	}, now)
	if missingValue.Code != 400 || !strings.Contains(missingValue.Body.String(), "InvalidParameterException") {
		t.Fatalf("empty attribute value: status=%d body=%q", missingValue.Code, missingValue.Body.String())
	}

	setSub := mustJSONTarget(t, handler, "AWSCognitoIdentityProviderService.AdminCreateUser", "cognito-idp", map[string]any{
		"UserPoolId": poolID,
		"Username":   "sub-user",
		"UserAttributes": []any{
			map[string]any{"Name": "sub", "Value": "caller-chosen"},
		},
	}, now)
	if setSub.Code != 400 || !strings.Contains(setSub.Body.String(), "cannot set sub") {
		t.Fatalf("set sub: status=%d body=%q", setSub.Code, setSub.Body.String())
	}
}
