package server

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/catalog"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authz"
	kmssvc "github.com/Kyaxris-Labs/Noctaxris/internal/services/kms"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func (s *Server) handleKMS(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID, action string,
	verified *authn.Verified,
	readOnly bool,
) {
	params := jsonBodyMap(body)
	accountID := verified.AccountID

	if action == "ReEncrypt" {
		s.handleKMSReEncrypt(w, r, body, requestID, eventID, params, verified, readOnly)
		return
	}

	resource := "*"
	var (
		key       store.Key
		keyID     string
		keyPolicy string
		needsKey  bool
		err       error
	)

	keyParam, _ := params["KeyId"].(string)
	aliasParam, _ := params["AliasName"].(string)

	// A missing key must not answer differently for a caller that has no
	// permission on it. Each resolution failure below asks this helper whether
	// the caller's identity would allow the action on the key ARN it named, and
	// only then reports NotFound.
	writeLookupError := func(identifier, message string) {
		kmsAction := normalizeAction(action)
		if s.authorizeDataplaneKMS(verified, kmsAction, s.kmsProvisionalARN(accountID, identifier), "", false, nil) {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
				message, readOnly, eventID, verified)
			return
		}
		s.writeKMSError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform "+kmsAction+".", readOnly, eventID, verified)
	}

	switch action {
	case catalog.ActionKMSCreateKey, "CreateKey",
		catalog.ActionKMSListKeys, "ListKeys",
		catalog.ActionKMSListAliases, "ListAliases":
		needsKey = false
		resource = "*"
	case catalog.ActionKMSCreateAlias, "CreateAlias":
		needsKey = true
		targetID, _ := params["TargetKeyId"].(string)
		if targetID == "" {
			targetID = keyParam
		}
		if targetID == "" {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"TargetKeyId is required.", readOnly, eventID, verified)
			return
		}
		keyID, err = s.store.ResolveKeyID(accountID, targetID)
		if err != nil {
			writeLookupError(targetID, "Key not found.")
			return
		}
	case catalog.ActionKMSDeleteAlias, "DeleteAlias":
		needsKey = false
		resource = "*"
	case catalog.ActionKMSUpdateAlias, "UpdateAlias":
		// Retargeting an alias touches the destination CMK, so authorize
		// against that key and its key policy rather than a bare "*".
		targetID, _ := params["TargetKeyId"].(string)
		if strings.TrimSpace(targetID) == "" {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"TargetKeyId is required.", readOnly, eventID, verified)
			return
		}
		needsKey = true
		keyID, err = s.store.ResolveKeyID(accountID, targetID)
		if err != nil {
			writeLookupError(targetID, "Target key not found.")
			return
		}
	case catalog.ActionKMSDecrypt, "Decrypt":
		needsKey = true
		if keyParam != "" {
			keyID, err = s.store.ResolveKeyID(accountID, keyParam)
			if err != nil {
				writeLookupError(keyParam, "Key not found.")
				return
			}
		} else {
			blob, decErr := kmssvc.DecodeBinaryField(params["CiphertextBlob"])
			if decErr != nil || len(blob) == 0 {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
					"CiphertextBlob is required.", readOnly, eventID, verified)
				return
			}
			embedded, kidErr := kmssvc.KeyIDFromCiphertext(blob)
			if kidErr != nil {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
					"KeyId is required.", readOnly, eventID, verified)
				return
			}
			keyID, err = s.store.ResolveKeyID(accountID, embedded)
			if err != nil {
				writeLookupError(embedded, "Key not found.")
				return
			}
		}
	case catalog.ActionKMSRetireGrant, "RetireGrant":
		// A grant belongs to exactly one CMK. Authorization uses that key even
		// when the caller also sends a KeyId, so a key they control cannot
		// retire a grant on a different CMK.
		grantID, _ := params["GrantId"].(string)
		grantID = strings.TrimSpace(grantID)
		if grantID == "" {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"GrantId is required.", readOnly, eventID, verified)
			return
		}
		grantKey, grantErr := s.store.GrantKeyID(grantID)
		if grantErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
				"Grant not found.", readOnly, eventID, verified)
			return
		}
		if strings.TrimSpace(keyParam) != "" {
			supplied, resolveErr := s.store.ResolveKeyID(accountID, keyParam)
			if resolveErr != nil {
				writeLookupError(keyParam, "Key not found.")
				return
			}
			if supplied != grantKey {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
					"Grant not found.", readOnly, eventID, verified)
				return
			}
		}
		keyID = grantKey
		needsKey = true
	case catalog.ActionKMSRevokeGrant, "RevokeGrant":
		needsKey = true
		if keyParam == "" {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"KeyId is required.", readOnly, eventID, verified)
			return
		}
		keyID, err = s.store.ResolveKeyID(accountID, keyParam)
		if err != nil {
			writeLookupError(keyParam, "Key not found.")
			return
		}
	default:
		needsKey = true
		if keyParam == "" {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"KeyId is required.", readOnly, eventID, verified)
			return
		}
		keyID, err = s.store.ResolveKeyID(accountID, keyParam)
		if err != nil {
			writeLookupError(keyParam, "Key not found.")
			return
		}
	}

	if needsKey && keyID != "" {
		key, err = s.store.GetKey(keyID)
		if err != nil {
			writeLookupError(keyID, "Key not found.")
			return
		}
		keyPolicy = key.KeyPolicy
		resource = key.ARN
	}

	encCtx, encCtxErr := kmssvc.ParseEncryptionContext(params["EncryptionContext"])
	if encCtxErr != nil {
		s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			encCtxErr.Error(), readOnly, eventID, verified)
		return
	}

	grantSatisfied := false
	if keyID != "" {
		ok, gerr := s.store.FindMatchingGrantWithContext(keyID, verified.Principal.ARN(), action, encCtx)
		if gerr == nil {
			grantSatisfied = ok
		}
	}

	if !s.authorizeDataplaneKMS(verified, normalizeAction(action), resource, keyPolicy, grantSatisfied, encCtx) {
		s.writeKMSError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform "+normalizeAction(action)+".", readOnly, eventID, verified)
		return
	}

	var payload []byte
	switch action {
	case catalog.ActionKMSCreateKey, "CreateKey":
		policyOverride, _ := params["Policy"].(string)
		keyUsage, _ := params["KeyUsage"].(string)
		keySpec, _ := params["KeySpec"].(string)
		if keySpec == "" {
			keySpec, _ = params["CustomerMasterKeySpec"].(string)
		}
		k, createErr := s.store.CreateKeyWithParams(store.CreateKeyParams{
			AccountID:      accountID,
			CreatorARN:     verified.Principal.ARN(),
			PolicyOverride: policyOverride,
			KeyUsage:       keyUsage,
			KeySpec:        keySpec,
		})
		if createErr != nil {
			if errors.Is(createErr, store.ErrUnsupportedKeySpec) {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
					createErr.Error(), readOnly, eventID, verified)
				return
			}
			if strings.Contains(createErr.Error(), "unsupported KeyUsage") {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
					createErr.Error(), readOnly, eventID, verified)
				return
			}
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to create key.", readOnly, eventID, verified)
			return
		}
		if tags := parseKMSTags(params["Tags"]); len(tags) > 0 {
			if _, tagErr := s.store.TagResources(accountID, []string{k.ARN}, tags); tagErr != nil {
				s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
					"Unable to tag key.", readOnly, eventID, verified)
				return
			}
		}
		payload, err = kmssvc.CreateKeyJSON(k)
	case catalog.ActionKMSDescribeKey, "DescribeKey":
		payload, err = kmssvc.DescribeKeyJSON(key)
	case catalog.ActionKMSListKeys, "ListKeys":
		keys, listErr := s.store.ListKeys(accountID)
		if listErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to list keys.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.ListKeysJSON(keys)
	case catalog.ActionKMSEnableKey, "EnableKey":
		if err := s.store.SetKeyState(keyID, store.KeyStateEnabled); err != nil {
			if errors.Is(err, store.ErrInvalidKeyState) {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "KMSInvalidStateException",
					"Key is pending deletion.", readOnly, eventID, verified)
				return
			}
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
				"Key not found.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.EmptyOKJSON()
	case catalog.ActionKMSDisableKey, "DisableKey":
		if err := s.store.SetKeyState(keyID, store.KeyStateDisabled); err != nil {
			if errors.Is(err, store.ErrInvalidKeyState) {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "KMSInvalidStateException",
					"Key is pending deletion.", readOnly, eventID, verified)
				return
			}
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
				"Key not found.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.EmptyOKJSON()
	case catalog.ActionKMSScheduleKeyDeletion, "ScheduleKeyDeletion":
		window := intParam(params["PendingWindowInDays"], 0)
		scheduled, schedErr := s.store.ScheduleKeyDeletion(keyID, window)
		if schedErr != nil {
			if errors.Is(schedErr, store.ErrInvalidKeyState) {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "KMSInvalidStateException",
					"Key is not in a valid state for deletion.", readOnly, eventID, verified)
				return
			}
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
				"Key not found.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.ScheduleKeyDeletionJSON(scheduled)
	case catalog.ActionKMSCancelKeyDeletion, "CancelKeyDeletion":
		if err := s.store.CancelKeyDeletion(keyID); err != nil {
			if errors.Is(err, store.ErrInvalidKeyState) {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "KMSInvalidStateException",
					"Key is not pending deletion.", readOnly, eventID, verified)
				return
			}
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
				"Key not found.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.CancelKeyDeletionJSON(key.ARN)
	case catalog.ActionKMSEnableKeyRotation, "EnableKeyRotation":
		if err := s.store.SetKeyRotationEnabled(keyID, true); err != nil {
			if errors.Is(err, store.ErrUnsupportedKeyRotation) {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "UnsupportedOperationException",
					"Key rotation is supported only for symmetric ENCRYPT_DECRYPT keys.", readOnly, eventID, verified)
				return
			}
			if errors.Is(err, store.ErrInvalidKeyState) {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "KMSInvalidStateException",
					"Key is not in a valid state for rotation.", readOnly, eventID, verified)
				return
			}
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
				"Key not found.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.EmptyOKJSON()
	case catalog.ActionKMSDisableKeyRotation, "DisableKeyRotation":
		if err := s.store.SetKeyRotationEnabled(keyID, false); err != nil {
			if errors.Is(err, store.ErrUnsupportedKeyRotation) {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "UnsupportedOperationException",
					"Key rotation is supported only for symmetric ENCRYPT_DECRYPT keys.", readOnly, eventID, verified)
				return
			}
			if errors.Is(err, store.ErrInvalidKeyState) {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "KMSInvalidStateException",
					"Key is not in a valid state for rotation.", readOnly, eventID, verified)
				return
			}
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
				"Key not found.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.EmptyOKJSON()
	case catalog.ActionKMSGetKeyRotationStatus, "GetKeyRotationStatus":
		enabled, rotErr := s.store.GetKeyRotationEnabled(keyID)
		if rotErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
				"Key not found.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.GetKeyRotationStatusJSON(enabled)
	case catalog.ActionKMSGetKeyPolicy, "GetKeyPolicy":
		policy, getErr := s.store.GetKeyPolicy(keyID)
		if getErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
				"Key not found.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.GetKeyPolicyJSON(policy)
	case catalog.ActionKMSPutKeyPolicy, "PutKeyPolicy":
		policy, _ := params["Policy"].(string)
		if err := authz.ValidateResourcePolicyDocument(policy); err != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "MalformedPolicyDocumentException",
				err.Error(), readOnly, eventID, verified)
			return
		}
		if err := s.store.PutKeyPolicy(keyID, policy); err != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"Unable to put key policy.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.EmptyOKJSON()
	case catalog.ActionKMSEncrypt, "Encrypt":
		if !store.KeyUsableForCrypto(key.KeyState) {
			s.writeKMSCryptoStateError(w, r, body, requestID, key.KeyState, readOnly, eventID, verified)
			return
		}
		if key.KeyUsage != store.KeyUsageEncryptDecrypt {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "InvalidKeyUsageException",
				"KeyUsage does not allow Encrypt.", readOnly, eventID, verified)
			return
		}
		if rotErr := s.store.MaybeAutoRotate(keyID, time.Time{}); rotErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to auto-rotate key material.", readOnly, eventID, verified)
			return
		}
		plain, decErr := kmssvc.DecodeBinaryField(params["Plaintext"])
		if decErr != nil || len(plain) == 0 {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"Plaintext is required.", readOnly, eventID, verified)
			return
		}
		cmk, unsealErr := s.store.UnsealKeyMaterial(keyID)
		if unsealErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to load key material.", readOnly, eventID, verified)
			return
		}
		ct, encErr := kmssvc.EncryptUnderCMK(cmk, keyID, plain, encCtx)
		if encErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to encrypt.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.EncryptJSON(key.ARN, ct)
	case catalog.ActionKMSDecrypt, "Decrypt":
		blob, decErr := kmssvc.DecodeBinaryField(params["CiphertextBlob"])
		if decErr != nil || len(blob) == 0 {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"CiphertextBlob is required.", readOnly, eventID, verified)
			return
		}
		if !store.KeyUsableForCrypto(key.KeyState) {
			s.writeKMSCryptoStateError(w, r, body, requestID, key.KeyState, readOnly, eventID, verified)
			return
		}
		if key.KeyUsage != store.KeyUsageEncryptDecrypt {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "InvalidKeyUsageException",
				"KeyUsage does not allow Decrypt.", readOnly, eventID, verified)
			return
		}
		if strings.TrimSpace(keyParam) != "" {
			embedded, kidErr := kmssvc.KeyIDFromCiphertext(blob)
			if kidErr == nil && embedded != "" && embedded != keyID {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "IncorrectKeyException",
					"The key ID in the request does not match the key used to encrypt the ciphertext.", readOnly, eventID, verified)
				return
			}
		}
		plain, openErr := s.store.DecryptBlobWithKeyContext(keyID, blob, encCtx)
		if openErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "InvalidCiphertextException",
				"Unable to decrypt ciphertext.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.DecryptJSON(key.ARN, plain)
	case catalog.ActionKMSGenerateDataKey, "GenerateDataKey",
		catalog.ActionKMSGenerateDataKeyWithoutPlaintext, "GenerateDataKeyWithoutPlaintext":
		if !store.KeyUsableForCrypto(key.KeyState) {
			s.writeKMSCryptoStateError(w, r, body, requestID, key.KeyState, readOnly, eventID, verified)
			return
		}
		if key.KeyUsage != store.KeyUsageEncryptDecrypt {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "InvalidKeyUsageException",
				"KeyUsage does not allow GenerateDataKey.", readOnly, eventID, verified)
			return
		}
		if rotErr := s.store.MaybeAutoRotate(keyID, time.Time{}); rotErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to auto-rotate key material.", readOnly, eventID, verified)
			return
		}
		dek := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, dek); err != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to generate data key.", readOnly, eventID, verified)
			return
		}
		cmk, unsealErr := s.store.UnsealKeyMaterial(keyID)
		if unsealErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to load key material.", readOnly, eventID, verified)
			return
		}
		ct, encErr := kmssvc.EncryptUnderCMK(cmk, keyID, dek, encCtx)
		if encErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to encrypt data key.", readOnly, eventID, verified)
			return
		}
		includePlain := action == catalog.ActionKMSGenerateDataKey || action == "GenerateDataKey"
		payload, err = kmssvc.GenerateDataKeyJSON(key.ARN, dek, ct, includePlain)
	case catalog.ActionKMSCreateGrant, "CreateGrant":
		if !store.KeyUsableForCrypto(key.KeyState) {
			s.writeKMSCryptoStateError(w, r, body, requestID, key.KeyState, readOnly, eventID, verified)
			return
		}
		grantee, _ := params["GranteePrincipal"].(string)
		retiring, _ := params["RetiringPrincipal"].(string)
		// Omitted retiring principal is the caller. The grantee can retire
		// only when the grant lists the RetireGrant operation.
		if strings.TrimSpace(retiring) == "" && verified != nil {
			retiring = verified.Principal.ARN()
		}
		name, _ := params["Name"].(string)
		ops := stringSliceParam(params["Operations"])
		constraints, constrErr := parseKMSGrantConstraints(params["Constraints"])
		if constrErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				constrErr.Error(), readOnly, eventID, verified)
			return
		}
		g, createErr := s.store.CreateGrantWithConstraints(accountID, keyID, grantee, retiring, ops, name, constraints)
		if createErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"Unable to create grant.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.CreateGrantJSON(g)
	case catalog.ActionKMSListGrants, "ListGrants":
		grants, listErr := s.store.ListGrants(keyID)
		if listErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to list grants.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.ListGrantsJSON(grants)
	case catalog.ActionKMSRetireGrant, "RetireGrant":
		grantID, _ := params["GrantId"].(string)
		if err := s.store.RetireGrant(grantID, verified.Principal.ARN()); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
					"Grant not found.", readOnly, eventID, verified)
				return
			}
			s.writeKMSError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
				"Unable to retire grant.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.EmptyOKJSON()
	case catalog.ActionKMSRevokeGrant, "RevokeGrant":
		grantID, _ := params["GrantId"].(string)
		if strings.TrimSpace(grantID) == "" {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"GrantId is required.", readOnly, eventID, verified)
			return
		}
		if err := s.store.RevokeGrantOnKey(keyID, grantID); err != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
				"Grant not found.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.EmptyOKJSON()
	case catalog.ActionKMSCreateAlias, "CreateAlias":
		if aliasParam == "" {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"AliasName is required.", readOnly, eventID, verified)
			return
		}
		if err := s.store.CreateAlias(accountID, aliasParam, keyID); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") ||
				strings.Contains(strings.ToLower(err.Error()), "constraint") {
				s.writeKMSError(w, r, body, requestID, http.StatusConflict, "AlreadyExistsException",
					"Alias already exists.", readOnly, eventID, verified)
				return
			}
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"Unable to create alias.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.EmptyOKJSON()
	case catalog.ActionKMSListAliases, "ListAliases":
		aliases, listErr := s.store.ListAliases(accountID)
		if listErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to list aliases.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.ListAliasesJSON(aliases, accountID)
	case catalog.ActionKMSDeleteAlias, "DeleteAlias":
		if aliasParam == "" {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"AliasName is required.", readOnly, eventID, verified)
			return
		}
		if err := s.store.DeleteAlias(accountID, aliasParam); err != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
				"Alias not found.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.EmptyOKJSON()
	case catalog.ActionKMSUpdateAlias, "UpdateAlias":
		if aliasParam == "" {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"AliasName is required.", readOnly, eventID, verified)
			return
		}
		// The destination key was resolved and authorized above (TargetKeyId is
		// required there), so retarget the alias at that key.
		if err := s.store.UpdateAlias(accountID, aliasParam, keyID); err != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
				"Alias not found.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.EmptyOKJSON()
	case catalog.ActionKMSListResourceTags, "ListResourceTags":
		tags, listErr := s.store.ListResourceTags(accountID, key.ARN)
		if listErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to list tags.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.ListResourceTagsJSON(tags)
	case catalog.ActionKMSTagResource, "TagResource":
		tags := parseKMSTags(params["Tags"])
		if len(tags) == 0 {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"Tags is required.", readOnly, eventID, verified)
			return
		}
		if _, tagErr := s.store.TagResources(accountID, []string{key.ARN}, tags); tagErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to tag key.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.EmptyOKJSON()
	case catalog.ActionKMSUntagResource, "UntagResource":
		keys := parseKMSTagKeys(params["TagKeys"])
		if len(keys) == 0 {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"TagKeys is required.", readOnly, eventID, verified)
			return
		}
		if _, untagErr := s.store.UntagResources(accountID, []string{key.ARN}, keys); untagErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to untag key.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.EmptyOKJSON()
	case catalog.ActionKMSSign, "Sign":
		if !store.KeyUsableForCrypto(key.KeyState) {
			s.writeKMSCryptoStateError(w, r, body, requestID, key.KeyState, readOnly, eventID, verified)
			return
		}
		if !store.IsAsymmetricSignVerify(key) {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "InvalidKeyUsageException",
				"Sign requires an asymmetric SIGN_VERIFY key.", readOnly, eventID, verified)
			return
		}
		msg, msgErr := kmssvc.DecodeBinaryField(params["Message"])
		if msgErr != nil || len(msg) == 0 {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"Message is required.", readOnly, eventID, verified)
			return
		}
		signingAlg, _ := params["SigningAlgorithm"].(string)
		messageType, _ := params["MessageType"].(string)
		alg, algErr := kmssvc.NormalizeSigningAlgorithm(signingAlg)
		if algErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				algErr.Error(), readOnly, eventID, verified)
			return
		}
		priv, unsealErr := s.store.UnsealRSAPrivateKey(keyID)
		if unsealErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to load key material.", readOnly, eventID, verified)
			return
		}
		sig, signErr := kmssvc.SignRSA(priv, msg, alg, messageType)
		if signErr != nil {
			if errors.Is(signErr, kmssvc.ErrInvalidDigestLength) || errors.Is(signErr, kmssvc.ErrInvalidMessageType) {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
					signErr.Error(), readOnly, eventID, verified)
				return
			}
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to sign.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.SignJSON(key.ARN, sig, alg)
	case catalog.ActionKMSVerify, "Verify":
		if !store.KeyUsableForCrypto(key.KeyState) {
			s.writeKMSCryptoStateError(w, r, body, requestID, key.KeyState, readOnly, eventID, verified)
			return
		}
		if !store.IsAsymmetricSignVerify(key) {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "InvalidKeyUsageException",
				"Verify requires an asymmetric SIGN_VERIFY key.", readOnly, eventID, verified)
			return
		}
		msg, msgErr := kmssvc.DecodeBinaryField(params["Message"])
		if msgErr != nil || len(msg) == 0 {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"Message is required.", readOnly, eventID, verified)
			return
		}
		sig, sigErr := kmssvc.DecodeBinaryField(params["Signature"])
		if sigErr != nil || len(sig) == 0 {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"Signature is required.", readOnly, eventID, verified)
			return
		}
		signingAlg, _ := params["SigningAlgorithm"].(string)
		messageType, _ := params["MessageType"].(string)
		alg, algErr := kmssvc.NormalizeSigningAlgorithm(signingAlg)
		if algErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				algErr.Error(), readOnly, eventID, verified)
			return
		}
		priv, unsealErr := s.store.UnsealRSAPrivateKey(keyID)
		if unsealErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to load key material.", readOnly, eventID, verified)
			return
		}
		valid, verifyErr := kmssvc.VerifyRSA(&priv.PublicKey, msg, sig, alg, messageType)
		if verifyErr != nil {
			if errors.Is(verifyErr, kmssvc.ErrInvalidDigestLength) || errors.Is(verifyErr, kmssvc.ErrInvalidMessageType) {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
					verifyErr.Error(), readOnly, eventID, verified)
				return
			}
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to verify.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.VerifyJSON(key.ARN, valid, alg)
	case catalog.ActionKMSGetPublicKey, "GetPublicKey":
		if !store.IsAsymmetricSignVerify(key) {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "UnsupportedOperationException",
				"GetPublicKey is supported only for asymmetric SIGN_VERIFY keys.", readOnly, eventID, verified)
			return
		}
		if !store.KeyUsableForCrypto(key.KeyState) {
			s.writeKMSCryptoStateError(w, r, body, requestID, key.KeyState, readOnly, eventID, verified)
			return
		}
		priv, unsealErr := s.store.UnsealRSAPrivateKey(keyID)
		if unsealErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to load key material.", readOnly, eventID, verified)
			return
		}
		pemSPKI, pemErr := kmssvc.PublicKeyPEMSPKI(&priv.PublicKey)
		if pemErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to export public key.", readOnly, eventID, verified)
			return
		}
		payload, err = kmssvc.GetPublicKeyJSON(key.ARN, pemSPKI, key.KeySpec, key.KeyUsage, kmssvc.LabSigningAlgorithms())
	default:
		s.writeKMSError(w, r, body, requestID, http.StatusNotImplemented, "NotImplemented",
			"This KMS action is not implemented.", readOnly, eventID, verified)
		return
	}

	if err != nil {
		s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeJSONOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, "kms.amazonaws.com", eventNameForRequest(r), readOnly)
}

func (s *Server) handleKMSReEncrypt(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	params map[string]any,
	verified *authn.Verified,
	readOnly bool,
) {
	accountID := verified.AccountID

	destParam, _ := params["DestinationKeyId"].(string)
	if strings.TrimSpace(destParam) == "" {
		s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			"DestinationKeyId is required.", readOnly, eventID, verified)
		return
	}

	blob, decErr := kmssvc.DecodeBinaryField(params["CiphertextBlob"])
	if decErr != nil || len(blob) == 0 {
		s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			"CiphertextBlob is required.", readOnly, eventID, verified)
		return
	}

	sourceParam, _ := params["SourceKeyId"].(string)
	var (
		sourceKeyID string
		err         error
	)
	// Any resolve failure asks whether the caller could have acted on the key it
	// named, so a missing key and a denied key answer the same way.
	denyOrNotFound := func(identifier, kmsAction, message string) {
		if s.authorizeDataplaneKMS(verified, kmsAction, s.kmsProvisionalARN(accountID, identifier), "", false, nil) {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "NotFoundException",
				message, readOnly, eventID, verified)
			return
		}
		s.writeKMSError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform "+kmsAction+".", readOnly, eventID, verified)
	}
	if strings.TrimSpace(sourceParam) != "" {
		sourceKeyID, err = s.store.ResolveKeyID(accountID, sourceParam)
		if err != nil {
			denyOrNotFound(sourceParam, catalog.ActionKMSReEncryptFrom, "Source key not found.")
			return
		}
		if embedded, kidErr := kmssvc.KeyIDFromCiphertext(blob); kidErr == nil && embedded != "" {
			embeddedID, resolveErr := s.store.ResolveKeyID(accountID, embedded)
			if resolveErr == nil && embeddedID != sourceKeyID {
				s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "IncorrectKeyException",
					"The key ID in CiphertextBlob does not match SourceKeyId.", readOnly, eventID, verified)
				return
			}
		}
	} else {
		embedded, kidErr := kmssvc.KeyIDFromCiphertext(blob)
		if kidErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				"SourceKeyId is required.", readOnly, eventID, verified)
			return
		}
		sourceKeyID, err = s.store.ResolveKeyID(accountID, embedded)
		if err != nil {
			denyOrNotFound(embedded, catalog.ActionKMSReEncryptFrom, "Source key not found.")
			return
		}
	}

	destKeyID, err := s.store.ResolveKeyID(accountID, destParam)
	if err != nil {
		denyOrNotFound(destParam, catalog.ActionKMSReEncryptTo, "Destination key not found.")
		return
	}

	sourceKey, err := s.store.GetKey(sourceKeyID)
	if err != nil || sourceKey.AccountID != accountID {
		denyOrNotFound(sourceKeyID, catalog.ActionKMSReEncryptFrom, "Source key not found.")
		return
	}
	destKey, err := s.store.GetKey(destKeyID)
	if err != nil || destKey.AccountID != accountID {
		denyOrNotFound(destKeyID, catalog.ActionKMSReEncryptTo, "Destination key not found.")
		return
	}

	srcEncCtx, srcCtxErr := kmssvc.ParseEncryptionContext(params["SourceEncryptionContext"])
	if srcCtxErr != nil {
		s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			srcCtxErr.Error(), readOnly, eventID, verified)
		return
	}
	if srcEncCtx == nil {
		// AWS accepts EncryptionContext as an alias for source context.
		srcEncCtx, srcCtxErr = kmssvc.ParseEncryptionContext(params["EncryptionContext"])
		if srcCtxErr != nil {
			s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				srcCtxErr.Error(), readOnly, eventID, verified)
			return
		}
	}
	destEncCtx, destCtxErr := kmssvc.ParseEncryptionContext(params["DestinationEncryptionContext"])
	if destCtxErr != nil {
		s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			destCtxErr.Error(), readOnly, eventID, verified)
		return
	}
	if destEncCtx == nil {
		destEncCtx = srcEncCtx
	}

	grantFrom := false
	if ok, gerr := s.store.FindMatchingGrantWithContext(sourceKeyID, verified.Principal.ARN(), catalog.ActionKMSReEncryptFrom, srcEncCtx); gerr == nil {
		grantFrom = ok
	}
	grantTo := false
	if ok, gerr := s.store.FindMatchingGrantWithContext(destKeyID, verified.Principal.ARN(), catalog.ActionKMSReEncryptTo, destEncCtx); gerr == nil {
		grantTo = ok
	}

	if !s.authorizeDataplaneKMS(verified, catalog.ActionKMSReEncryptFrom, sourceKey.ARN, sourceKey.KeyPolicy, grantFrom, srcEncCtx) {
		s.writeKMSError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform "+catalog.ActionKMSReEncryptFrom+".", readOnly, eventID, verified)
		return
	}
	if !s.authorizeDataplaneKMS(verified, catalog.ActionKMSReEncryptTo, destKey.ARN, destKey.KeyPolicy, grantTo, destEncCtx) {
		s.writeKMSError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform "+catalog.ActionKMSReEncryptTo+".", readOnly, eventID, verified)
		return
	}

	if !store.KeyUsableForCrypto(sourceKey.KeyState) {
		s.writeKMSCryptoStateError(w, r, body, requestID, sourceKey.KeyState, readOnly, eventID, verified)
		return
	}
	if !store.KeyUsableForCrypto(destKey.KeyState) {
		s.writeKMSCryptoStateError(w, r, body, requestID, destKey.KeyState, readOnly, eventID, verified)
		return
	}

	plain, openErr := s.store.DecryptBlobWithKeyContext(sourceKeyID, blob, srcEncCtx)
	if openErr != nil {
		s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "InvalidCiphertextException",
			"Unable to decrypt ciphertext.", readOnly, eventID, verified)
		return
	}

	if rotErr := s.store.MaybeAutoRotate(destKeyID, time.Time{}); rotErr != nil {
		s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to auto-rotate key material.", readOnly, eventID, verified)
		return
	}
	destCMK, unsealErr := s.store.UnsealKeyMaterial(destKeyID)
	if unsealErr != nil {
		s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to load destination key material.", readOnly, eventID, verified)
		return
	}
	ct, encErr := kmssvc.EncryptUnderCMK(destCMK, destKeyID, plain, destEncCtx)
	if encErr != nil {
		s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to encrypt.", readOnly, eventID, verified)
		return
	}

	payload, err := kmssvc.ReEncryptJSON(sourceKey.ARN, destKey.ARN, ct)
	if err != nil {
		s.writeKMSError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeJSONOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, "kms.amazonaws.com", "ReEncrypt", readOnly)
}

// parseStringMapTags parses SQS/Lambda Tags maps ({"k":"v"}).
func parseStringMapTags(v any) map[string]string {
	return stringMapParam(v)
}

func resourceTagsToMap(tags []store.ResourceTag) map[string]string {
	out := make(map[string]string, len(tags))
	for _, t := range tags {
		out[t.Key] = t.Value
	}
	return out
}

func (s *Server) writeKMSCryptoStateError(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID string,
	keyState string,
	readOnly bool,
	eventID string,
	verified *authn.Verified,
) {
	switch keyState {
	case store.KeyStatePendingDeletion:
		s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "KMSInvalidStateException",
			"Key is pending deletion.", readOnly, eventID, verified)
	default:
		s.writeKMSError(w, r, body, requestID, http.StatusBadRequest, "DisabledException",
			"Key is disabled.", readOnly, eventID, verified)
	}
}

func (s *Server) writeKMSError(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID string,
	status int,
	code, message string,
	readOnly bool,
	eventID string,
	verified *authn.Verified,
) {
	_ = body
	w.Header().Set(requestIDHeader, requestID)
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(status)
	payload, _ := json.Marshal(map[string]string{
		"__type":  code,
		"message": message,
	})
	_, _ = w.Write(payload)

	accessKeyID := ""
	accountID := ""
	if verified != nil {
		accessKeyID = verified.AccessKeyID
		accountID = verified.AccountID
	}
	s.auditAPIError(r, requestID, eventID, code, message, readOnly, accessKeyID, accountID, verified != nil)
}

// kmsProvisionalARN builds the ARN a lookup failure should be authorized
// against, so a missing key is not distinguishable from a denied one.
func (s *Server) kmsProvisionalARN(accountID, identifier string) string {
	id := strings.TrimSpace(identifier)
	if strings.HasPrefix(id, "arn:aws:kms:") {
		return id
	}
	if strings.HasPrefix(id, "alias/") {
		return store.AliasARN(store.DefaultKMSRegion, accountID, id)
	}
	if id == "" {
		return "*"
	}
	return store.KeyARN(store.DefaultKMSRegion, accountID, id)
}

func parseKMSTagKeys(v any) []string {
	raw, ok := v.([]any)
	if !ok || len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		switch t := item.(type) {
		case string:
			if k := strings.TrimSpace(t); k != "" {
				out = append(out, k)
			}
		}
	}
	return out
}

func parseKMSGrantConstraints(v any) (store.GrantConstraints, error) {
	var out store.GrantConstraints
	if v == nil {
		return out, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return out, fmt.Errorf("Constraints must be an object")
	}
	for k := range m {
		switch k {
		case "EncryptionContextEquals", "EncryptionContextSubset":
		default:
			return out, fmt.Errorf("Constraints.%s is not supported", k)
		}
	}
	if raw, exists := m["EncryptionContextEquals"]; exists && raw != nil {
		eq, ok := grantConstraintStringMap(raw)
		if !ok {
			return out, fmt.Errorf("Constraints.EncryptionContextEquals must be a string map")
		}
		out.EncryptionContextEquals = eq
	}
	if raw, exists := m["EncryptionContextSubset"]; exists && raw != nil {
		sub, ok := grantConstraintStringMap(raw)
		if !ok {
			return out, fmt.Errorf("Constraints.EncryptionContextSubset must be a string map")
		}
		out.EncryptionContextSubset = sub
	}
	return out, nil
}

func grantConstraintStringMap(v any) (map[string]string, bool) {
	switch t := v.(type) {
	case map[string]string:
		out := make(map[string]string, len(t))
		for k, val := range t {
			out[k] = val
		}
		return out, true
	case map[string]any:
		out := make(map[string]string, len(t))
		for k, val := range t {
			s, ok := val.(string)
			if !ok {
				return nil, false
			}
			out[k] = s
		}
		return out, true
	default:
		return nil, false
	}
}
