package cognitoidentity

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func TestCognitoIdentityJSONShapes(t *testing.T) {
	pool := store.CognitoIdentityPool{
		IdentityPoolID: "us-east-1:8f3c1a20-6b14-4d2e-9a77-0c5b1e6d4a18",
		Name:           "desk",
		AllowUnauth:    false,
	}
	raw, err := CreateIdentityPoolJSON(pool)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"AllowUnauthenticatedIdentities":false`) {
		t.Fatalf("body=%s", raw)
	}
	exp := time.Unix(1_700_000_000, 0).UTC()
	credRaw, err := GetCredentialsForIdentityJSON(Credentials{
		IdentityID:   pool.IdentityPoolID,
		AccessKeyID:  "ASIAEXAMPLE",
		SecretKey:    "secret",
		SessionToken: "token",
		Expiration:   exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(credRaw, &body); err != nil {
		t.Fatal(err)
	}
	creds, _ := body["Credentials"].(map[string]any)
	if creds["Expiration"] != float64(exp.Unix()) {
		t.Fatalf("expiration %#v", creds["Expiration"])
	}
	if body["IdentityId"] != pool.IdentityPoolID {
		t.Fatalf("identity %#v", body["IdentityId"])
	}
}
