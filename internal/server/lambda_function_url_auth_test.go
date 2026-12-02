package server

import "testing"

func TestFunctionURLNoneRequiresBothInvokeActions(t *testing.T) {
	s := &Server{}
	account := "000000000001"
	arn := "arn:aws:lambda:us-east-1:000000000001:function:lane"
	authType := "NONE"
	onlyURL := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunctionUrl","Resource":"*"}]}`
	if s.authorizeFunctionURLNoneResourcePolicy(account, arn, onlyURL, authType) {
		t.Fatal("InvokeFunctionUrl alone must not allow a NONE URL")
	}
	onlyInvoke := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunction","Resource":"*"}]}`
	if s.authorizeFunctionURLNoneResourcePolicy(account, arn, onlyInvoke, authType) {
		t.Fatal("InvokeFunction alone must not allow a NONE URL")
	}
	both := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["lambda:InvokeFunctionUrl","lambda:InvokeFunction"],"Resource":"*"}]}`
	if !s.authorizeFunctionURLNoneResourcePolicy(account, arn, both, authType) {
		t.Fatal("both invoke actions must allow a NONE URL")
	}
	if s.authorizeFunctionURLNoneResourcePolicy(account, arn, "", authType) {
		t.Fatal("empty policy must deny")
	}
}
