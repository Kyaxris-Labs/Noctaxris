package store

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	// DefaultKMSRegion is the lab region embedded in KMS ARNs.
	DefaultKMSRegion = "us-east-1"

	KeyStateEnabled         = "Enabled"
	KeyStateDisabled        = "Disabled"
	KeyStatePendingDeletion = "PendingDeletion"

	KeyUsageEncryptDecrypt = "ENCRYPT_DECRYPT"
	KeyUsageSignVerify     = "SIGN_VERIFY"

	KeySpecSymmetricDefault = "SYMMETRIC_DEFAULT"
	KeySpecRSA2048          = "RSA_2048"

	cmkMaterialSize = 32
	rsa2048Bits     = 2048

	defaultPendingWindowDays = 30
	minPendingWindowDays     = 7
	maxPendingWindowDays     = 30

	// Lab convenience aliases approximating AWS-managed service keys.
	AliasAWSS3       = "alias/aws/s3"
	AliasAWSDynamoDB = "alias/aws/dynamodb"
	AliasAWSSQS      = "alias/aws/sqs"
)

// awsManagedConvenienceAliases are lab stand-ins for AWS-managed KMS key aliases.
var awsManagedConvenienceAliases = []string{AliasAWSS3, AliasAWSDynamoDB, AliasAWSSQS}

// ErrInvalidKeyState is returned when a KMS key is not in a compatible state.
var ErrInvalidKeyState = errors.New("invalid key state")

// ErrUnsupportedKeyRotation is returned when rotation is not allowed for the key.
var ErrUnsupportedKeyRotation = errors.New("key rotation not supported")

// ErrInvalidKeyUsage is returned when an operation is incompatible with KeyUsage/KeySpec.
var ErrInvalidKeyUsage = errors.New("invalid key usage")

// ErrUnsupportedKeySpec is returned when CreateKey receives an unsupported KeySpec.
var ErrUnsupportedKeySpec = errors.New("unsupported key spec")

// Key is a customer-managed KMS key record (material remains sealed).
type Key struct {
	KeyID               string
	AccountID           string
	ARN                 string
	KeyState            string
	KeyUsage            string
	KeySpec             string
	KeyPolicy           string
	CreationDate        string
	DeletionDate        string
	PendingWindowInDays int
	KeyRotationEnabled  bool
	LastRotationDate    string
	RotationPeriodDays  int
}

// CreateKeyParams configures CreateKey for symmetric or asymmetric lab CMKs.
type CreateKeyParams struct {
	AccountID      string
	CreatorARN     string
	PolicyOverride string
	KeyUsage       string
	KeySpec        string
}

// Alias is a KMS alias pointing at a CMK.
type Alias struct {
	AliasName   string
	AccountID   string
	TargetKeyID string
}

// GrantConstraints is the EncryptionContext ceiling on a KMS grant (lab subset of AWS Constraints).
type GrantConstraints struct {
	EncryptionContextEquals map[string]string `json:"EncryptionContextEquals,omitempty"`
	EncryptionContextSubset map[string]string `json:"EncryptionContextSubset,omitempty"`
}

// Grant is a KMS grant on a CMK.
type Grant struct {
	GrantID           string
	KeyID             string
	AccountID         string
	GranteePrincipal  string
	RetiringPrincipal string
	Operations        []string
	Name              string
	Constraints       GrantConstraints
}

// DefaultKeyPolicy returns the lab default key policy JSON allowing account root
// (and the creator IAM user, when creatorPrincipalARN is a user ARN) kms:* on the key.
func DefaultKeyPolicy(accountID, creatorPrincipalARN string) string {
	statements := []map[string]any{
		{
			"Sid":    "Enable IAM User Permissions",
			"Effect": "Allow",
			"Principal": map[string]any{
				"AWS": fmt.Sprintf("arn:aws:iam::%s:root", accountID),
			},
			"Action":   "kms:*",
			"Resource": "*",
		},
	}
	if isIAMUserARN(creatorPrincipalARN) {
		statements = append(statements, map[string]any{
			"Sid":    "Allow Key Creator",
			"Effect": "Allow",
			"Principal": map[string]any{
				"AWS": creatorPrincipalARN,
			},
			"Action":   "kms:*",
			"Resource": "*",
		})
	}
	doc := map[string]any{
		"Version":   "2012-10-17",
		"Id":        "key-default-1",
		"Statement": statements,
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		// Static structure; marshal failure is a programming error. Fail closed.
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"kms:*","Resource":"*"}]}`
	}
	return string(raw)
}

func isIAMUserARN(arn string) bool {
	return strings.Contains(arn, ":user/")
}

// KeyARN builds arn:aws:kms:REGION:ACCOUNT:key/KEYID.
func KeyARN(region, accountID, keyID string) string {
	if region == "" {
		region = DefaultKMSRegion
	}
	return fmt.Sprintf("arn:aws:kms:%s:%s:key/%s", region, accountID, keyID)
}

// AliasARN builds arn:aws:kms:REGION:ACCOUNT:alias/NAME (aliasName includes alias/ prefix).
func AliasARN(region, accountID, aliasName string) string {
	if region == "" {
		region = DefaultKMSRegion
	}
	name := strings.TrimPrefix(aliasName, "alias/")
	return fmt.Sprintf("arn:aws:kms:%s:%s:alias/%s", region, accountID, name)
}

// CreateKey mints a symmetric ENCRYPT_DECRYPT CMK, seals 32-byte material, and stores it.
func (s *Store) CreateKey(accountID, creatorARN, policyOverride string) (Key, error) {
	return s.CreateKeyWithParams(CreateKeyParams{
		AccountID:      accountID,
		CreatorARN:     creatorARN,
		PolicyOverride: policyOverride,
	})
}

// CreateKeyWithParams mints a CMK (symmetric AES or RSA_2048 SIGN_VERIFY), seals material, and stores it.
func (s *Store) CreateKeyWithParams(p CreateKeyParams) (Key, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Key{}, fmt.Errorf("create key: begin: %w", err)
	}
	defer tx.Rollback()
	k, err := s.createKeyTx(tx, p)
	if err != nil {
		return Key{}, err
	}
	if err := tx.Commit(); err != nil {
		return Key{}, fmt.Errorf("create key: commit: %w", err)
	}
	return k, nil
}

// GetKey returns a CMK by key ID. Runs the pending-deletion sweeper first.
func (s *Store) GetKey(keyID string) (Key, error) {
	return s.sweepThenGetKey(keyID)
}

// ListKeys returns CMKs for an account ordered by creation_date.
func (s *Store) ListKeys(accountID string) ([]Key, error) {
	if _, err := s.SweepExpiredPendingKeys(time.Now().UTC()); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(
		`SELECT key_id, account_id, arn, key_state, key_usage, COALESCE(key_spec, ''), key_policy, creation_date,
		        COALESCE(deletion_date, ''), COALESCE(key_rotation_enabled, 0),
		        COALESCE(last_rotation_date, ''), COALESCE(rotation_period_days, 0)
		 FROM kms_keys WHERE account_id = ? ORDER BY creation_date, key_id`,
		accountID,
	)
	if err != nil {
		return nil, fmt.Errorf("list keys %s: %w", accountID, err)
	}
	defer rows.Close()

	var out []Key
	for rows.Next() {
		var k Key
		var rotation int
		var period int
		if err := rows.Scan(&k.KeyID, &k.AccountID, &k.ARN, &k.KeyState, &k.KeyUsage, &k.KeySpec, &k.KeyPolicy, &k.CreationDate,
			&k.DeletionDate, &rotation, &k.LastRotationDate, &period); err != nil {
			return nil, fmt.Errorf("list keys %s: %w", accountID, err)
		}
		k.KeySpec = normalizeStoredKeySpec(k.KeySpec, k.KeyUsage)
		k.KeyRotationEnabled = rotation != 0
		k.RotationPeriodDays = period
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list keys %s: %w", accountID, err)
	}
	if out == nil {
		out = []Key{}
	}
	return out, nil
}

// SetKeyState sets Enabled or Disabled on a CMK.
func (s *Store) SetKeyState(keyID, state string) error {
	switch state {
	case KeyStateEnabled, KeyStateDisabled:
	default:
		return fmt.Errorf("set key state %s: invalid state %q", keyID, state)
	}
	k, err := s.GetKey(keyID)
	if err != nil {
		return err
	}
	if k.KeyState == KeyStatePendingDeletion {
		return fmt.Errorf("set key state %s: %w", keyID, ErrInvalidKeyState)
	}
	res, err := s.db.Exec(`UPDATE kms_keys SET key_state = ? WHERE key_id = ?`, state, keyID)
	if err != nil {
		return fmt.Errorf("set key state %s: %w", keyID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set key state %s: %w", keyID, err)
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ScheduleKeyDeletion moves a CMK to PendingDeletion and stores DeletionDate.
// pendingWindowInDays defaults to 30 and is clamped to 7–30.
func (s *Store) ScheduleKeyDeletion(keyID string, pendingWindowInDays int) (Key, error) {
	k, err := s.GetKey(keyID)
	if err != nil {
		return Key{}, err
	}
	switch k.KeyState {
	case KeyStateEnabled, KeyStateDisabled:
	default:
		return Key{}, fmt.Errorf("schedule key deletion %s: %w", keyID, ErrInvalidKeyState)
	}
	days := pendingWindowInDays
	if days <= 0 {
		days = defaultPendingWindowDays
	}
	if days < minPendingWindowDays {
		days = minPendingWindowDays
	}
	if days > maxPendingWindowDays {
		days = maxPendingWindowDays
	}
	deletionDate := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)
	res, err := s.db.Exec(
		`UPDATE kms_keys SET key_state = ?, deletion_date = ? WHERE key_id = ?`,
		KeyStatePendingDeletion, deletionDate, keyID,
	)
	if err != nil {
		return Key{}, fmt.Errorf("schedule key deletion %s: %w", keyID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return Key{}, fmt.Errorf("schedule key deletion %s: %w", keyID, err)
	}
	if affected == 0 {
		return Key{}, sql.ErrNoRows
	}
	k.KeyState = KeyStatePendingDeletion
	k.DeletionDate = deletionDate
	k.PendingWindowInDays = days
	return k, nil
}

// CancelKeyDeletion cancels PendingDeletion and sets the key to Disabled.
// Matches AWS KMS: cancel leaves the key Disabled; callers must EnableKey to use it again.
func (s *Store) CancelKeyDeletion(keyID string) error {
	k, err := s.GetKey(keyID)
	if err != nil {
		return err
	}
	if k.KeyState != KeyStatePendingDeletion {
		return fmt.Errorf("cancel key deletion %s: %w", keyID, ErrInvalidKeyState)
	}
	res, err := s.db.Exec(
		`UPDATE kms_keys SET key_state = ?, deletion_date = '' WHERE key_id = ?`,
		KeyStateDisabled, keyID,
	)
	if err != nil {
		return fmt.Errorf("cancel key deletion %s: %w", keyID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("cancel key deletion %s: %w", keyID, err)
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SetKeyRotationEnabled persists automatic rotation status for a symmetric ENCRYPT_DECRYPT CMK.
// When enabling, lab rotates sealed key material once immediately so rotation is more than a flag.
func (s *Store) SetKeyRotationEnabled(keyID string, enabled bool) error {
	k, err := s.GetKey(keyID)
	if err != nil {
		return err
	}
	if k.KeyUsage != KeyUsageEncryptDecrypt {
		return fmt.Errorf("set key rotation %s: %w", keyID, ErrUnsupportedKeyRotation)
	}
	if k.KeyState == KeyStatePendingDeletion {
		return fmt.Errorf("set key rotation %s: %w", keyID, ErrInvalidKeyState)
	}
	flag := 0
	if enabled {
		flag = 1
	}
	res, err := s.db.Exec(`UPDATE kms_keys SET key_rotation_enabled = ? WHERE key_id = ?`, flag, keyID)
	if err != nil {
		return fmt.Errorf("set key rotation %s: %w", keyID, err)
	}
	if _, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("set key rotation %s: %w", keyID, err)
	}
	if enabled {
		if err := s.RotateKeyMaterial(keyID); err != nil {
			return err
		}
	}
	return nil
}

// GetKeyRotationEnabled returns whether automatic key rotation is enabled.
func (s *Store) GetKeyRotationEnabled(keyID string) (bool, error) {
	k, err := s.GetKey(keyID)
	if err != nil {
		return false, err
	}
	return k.KeyRotationEnabled, nil
}

// KeyUsableForCrypto reports whether the key may be used for cryptographic operations.
func KeyUsableForCrypto(state string) bool {
	return state == KeyStateEnabled
}

// GetKeyPolicy returns the key policy document for keyID.
func (s *Store) GetKeyPolicy(keyID string) (string, error) {
	var policy string
	err := s.db.QueryRow(`SELECT key_policy FROM kms_keys WHERE key_id = ?`, keyID).Scan(&policy)
	if err != nil {
		return "", err
	}
	return policy, nil
}

// PutKeyPolicy replaces the key policy document.
func (s *Store) PutKeyPolicy(keyID, policy string) error {
	if strings.TrimSpace(policy) == "" {
		return fmt.Errorf("put key policy %s: policy is required", keyID)
	}
	if !json.Valid([]byte(policy)) {
		return fmt.Errorf("put key policy %s: policy is not valid JSON", keyID)
	}
	res, err := s.db.Exec(`UPDATE kms_keys SET key_policy = ? WHERE key_id = ?`, policy, keyID)
	if err != nil {
		return fmt.Errorf("put key policy %s: %w", keyID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("put key policy %s: %w", keyID, err)
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// UnsealKeyMaterial returns the plaintext CMK bytes for keyID.
func (s *Store) UnsealKeyMaterial(keyID string) ([]byte, error) {
	var sealed []byte
	err := s.db.QueryRow(`SELECT sealed_material FROM kms_keys WHERE key_id = ?`, keyID).Scan(&sealed)
	if err != nil {
		return nil, err
	}
	plain, err := Unseal(s.master, sealed)
	if err != nil {
		return nil, fmt.Errorf("unseal key material %s: %w", keyID, err)
	}
	return plain, nil
}

// UnsealRSAPrivateKey returns the RSA private key for a SIGN_VERIFY RSA_2048 CMK.
func (s *Store) UnsealRSAPrivateKey(keyID string) (*rsa.PrivateKey, error) {
	k, err := s.GetKey(keyID)
	if err != nil {
		return nil, err
	}
	if k.KeyUsage != KeyUsageSignVerify || k.KeySpec != KeySpecRSA2048 {
		return nil, fmt.Errorf("unseal rsa private key %s: %w", keyID, ErrInvalidKeyUsage)
	}
	plain, err := s.UnsealKeyMaterial(keyID)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(plain)
	if err != nil {
		return nil, fmt.Errorf("unseal rsa private key %s: parse pkcs8: %w", keyID, err)
	}
	priv, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("unseal rsa private key %s: not an RSA key", keyID)
	}
	return priv, nil
}

// IsAsymmetricSignVerify reports whether the key is an RSA SIGN_VERIFY lab key.
func IsAsymmetricSignVerify(k Key) bool {
	return k.KeyUsage == KeyUsageSignVerify && k.KeySpec == KeySpecRSA2048
}

// CreateAlias creates aliasName (must be alias/...) pointing at targetKeyID.
func (s *Store) CreateAlias(accountID, aliasName, targetKeyID string) error {
	aliasName = normalizeAliasName(aliasName)
	if !strings.HasPrefix(aliasName, "alias/") || aliasName == "alias/" {
		return fmt.Errorf("create alias: invalid alias name %q", aliasName)
	}
	target, err := s.GetKey(targetKeyID)
	if err != nil {
		return fmt.Errorf("create alias: target key: %w", err)
	}
	if strings.TrimSpace(target.AccountID) != strings.TrimSpace(accountID) {
		return fmt.Errorf("create alias: target key: %w", sql.ErrNoRows)
	}
	_, err = s.db.Exec(
		`INSERT INTO kms_aliases (alias_name, account_id, target_key_id) VALUES (?, ?, ?)`,
		aliasName, accountID, targetKeyID,
	)
	if err != nil {
		return fmt.Errorf("create alias %s: %w", aliasName, err)
	}
	return nil
}

// ListAliases returns aliases for an account.
func (s *Store) ListAliases(accountID string) ([]Alias, error) {
	rows, err := s.db.Query(
		`SELECT alias_name, account_id, target_key_id FROM kms_aliases
		 WHERE account_id = ? ORDER BY alias_name`,
		accountID,
	)
	if err != nil {
		return nil, fmt.Errorf("list aliases %s: %w", accountID, err)
	}
	defer rows.Close()

	var out []Alias
	for rows.Next() {
		var a Alias
		if err := rows.Scan(&a.AliasName, &a.AccountID, &a.TargetKeyID); err != nil {
			return nil, fmt.Errorf("list aliases %s: %w", accountID, err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list aliases %s: %w", accountID, err)
	}
	if out == nil {
		out = []Alias{}
	}
	return out, nil
}

// DeleteAlias removes an alias.
func (s *Store) DeleteAlias(accountID, aliasName string) error {
	aliasName = normalizeAliasName(aliasName)
	res, err := s.db.Exec(
		`DELETE FROM kms_aliases WHERE account_id = ? AND alias_name = ?`,
		accountID, aliasName,
	)
	if err != nil {
		return fmt.Errorf("delete alias %s: %w", aliasName, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete alias %s: %w", aliasName, err)
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// UpdateAlias retargets an existing alias.
func (s *Store) UpdateAlias(accountID, aliasName, targetKeyID string) error {
	aliasName = normalizeAliasName(aliasName)
	target, err := s.GetKey(targetKeyID)
	if err != nil {
		return fmt.Errorf("update alias: target key: %w", err)
	}
	if strings.TrimSpace(target.AccountID) != strings.TrimSpace(accountID) {
		return fmt.Errorf("update alias: target key: %w", sql.ErrNoRows)
	}
	res, err := s.db.Exec(
		`UPDATE kms_aliases SET target_key_id = ? WHERE account_id = ? AND alias_name = ?`,
		targetKeyID, accountID, aliasName,
	)
	if err != nil {
		return fmt.Errorf("update alias %s: %w", aliasName, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update alias %s: %w", aliasName, err)
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ResolveKeyID resolves a key id, key ARN, alias name, or alias ARN to a key UUID.
func (s *Store) ResolveKeyID(accountID, keyIdOrAliasOrArn string) (string, error) {
	id := strings.TrimSpace(keyIdOrAliasOrArn)
	if id == "" {
		return "", fmt.Errorf("resolve key id: empty identifier")
	}

	if strings.HasPrefix(id, "arn:aws:kms:") {
		parts := strings.Split(id, ":")
		if len(parts) < 6 {
			return "", fmt.Errorf("resolve key id: invalid ARN %q", id)
		}
		arnAccount := parts[4]
		resource := parts[5]
		if strings.HasPrefix(resource, "key/") {
			keyID := strings.TrimPrefix(resource, "key/")
			key, err := s.GetKey(keyID)
			if err != nil {
				return "", err
			}
			if arnAccount != "" && key.AccountID != arnAccount {
				return "", sql.ErrNoRows
			}
			return keyID, nil
		}
		if strings.HasPrefix(resource, "alias/") {
			aliasAccount := arnAccount
			if aliasAccount == "" {
				aliasAccount = accountID
			}
			return s.resolveAlias(aliasAccount, "alias/"+strings.TrimPrefix(resource, "alias/"))
		}
		return "", fmt.Errorf("resolve key id: unsupported ARN resource %q", resource)
	}

	if strings.HasPrefix(id, "alias/") {
		return s.resolveAlias(accountID, id)
	}

	// A bare key id stays resolvable across accounts: KMS key policies grant
	// cross-account use, and the caller is authorized against the key ARN and
	// its key policy before any decrypt or encrypt runs.
	if _, err := s.GetKey(id); err != nil {
		return "", err
	}
	return id, nil
}

func (s *Store) resolveAlias(accountID, aliasName string) (string, error) {
	aliasName = normalizeAliasName(aliasName)
	keyID, err := s.lookupAliasTarget(accountID, aliasName)
	if err == nil {
		return keyID, nil
	}
	if errors.Is(err, sql.ErrNoRows) && isAWSManagedConvenienceAlias(aliasName) {
		if _, ensErr := s.EnsureAWSManagedConvenienceAliases(accountID); ensErr != nil {
			return "", ensErr
		}
		return s.lookupAliasTarget(accountID, aliasName)
	}
	return "", err
}

func (s *Store) lookupAliasTarget(accountID, aliasName string) (string, error) {
	var keyID string
	err := s.db.QueryRow(
		`SELECT target_key_id FROM kms_aliases WHERE account_id = ? AND alias_name = ?`,
		accountID, aliasName,
	).Scan(&keyID)
	if err != nil {
		return "", err
	}
	return keyID, nil
}

func isAWSManagedConvenienceAlias(aliasName string) bool {
	aliasName = normalizeAliasName(aliasName)
	for _, a := range awsManagedConvenienceAliases {
		if aliasName == a {
			return true
		}
	}
	return false
}

// EnsureAWSManagedConvenienceAliases creates a per-account lab CMK and seeds
// alias/aws/s3, alias/aws/dynamodb, and alias/aws/sqs pointing at it.
// These are lab approximations of AWS-managed keys, not AWS-owned key parity.
// Idempotent: returns the existing target key id when any alias is already present.
func (s *Store) EnsureAWSManagedConvenienceAliases(accountID string) (string, error) {
	if strings.TrimSpace(accountID) == "" {
		return "", fmt.Errorf("ensure aws managed aliases: account id required")
	}

	tx, err := s.db.Begin()
	if err != nil {
		return "", fmt.Errorf("ensure aws managed aliases: begin: %w", err)
	}
	defer tx.Rollback()

	var existingKeyID string
	for _, alias := range awsManagedConvenienceAliases {
		var keyID string
		err := tx.QueryRow(
			`SELECT target_key_id FROM kms_aliases WHERE account_id = ? AND alias_name = ?`,
			accountID, alias,
		).Scan(&keyID)
		if err == nil {
			existingKeyID = keyID
			break
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("ensure aws managed aliases: lookup %s: %w", alias, err)
		}
	}

	keyID := existingKeyID
	if keyID == "" {
		k, createErr := s.createKeyTx(tx, CreateKeyParams{
			AccountID:  accountID,
			CreatorARN: fmt.Sprintf("arn:aws:iam::%s:root", accountID),
		})
		if createErr != nil {
			return "", fmt.Errorf("ensure aws managed aliases: create key: %w", createErr)
		}
		keyID = k.KeyID
	}

	for _, alias := range awsManagedConvenienceAliases {
		var current string
		err := tx.QueryRow(
			`SELECT target_key_id FROM kms_aliases WHERE account_id = ? AND alias_name = ?`,
			accountID, alias,
		).Scan(&current)
		switch {
		case err == nil:
			if current != keyID {
				if _, uerr := tx.Exec(
					`UPDATE kms_aliases SET target_key_id = ? WHERE account_id = ? AND alias_name = ?`,
					keyID, accountID, alias,
				); uerr != nil {
					return "", fmt.Errorf("ensure aws managed aliases: retarget %s: %w", alias, uerr)
				}
			}
		case errors.Is(err, sql.ErrNoRows):
			if _, ierr := tx.Exec(
				`INSERT INTO kms_aliases (alias_name, account_id, target_key_id) VALUES (?, ?, ?)`,
				alias, accountID, keyID,
			); ierr != nil {
				return "", fmt.Errorf("ensure aws managed aliases: insert %s: %w", alias, ierr)
			}
		default:
			return "", fmt.Errorf("ensure aws managed aliases: check %s: %w", alias, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("ensure aws managed aliases: commit: %w", err)
	}
	return keyID, nil
}

// createKeyTx inserts a CMK within an existing transaction.
func (s *Store) createKeyTx(tx *sql.Tx, p CreateKeyParams) (Key, error) {
	usage, spec, material, err := generateKeyMaterial(p.KeyUsage, p.KeySpec)
	if err != nil {
		return Key{}, err
	}
	sealed, err := Seal(s.master, material)
	if err != nil {
		return Key{}, fmt.Errorf("create key: seal material: %w", err)
	}
	policy := strings.TrimSpace(p.PolicyOverride)
	if policy == "" {
		policy = DefaultKeyPolicy(p.AccountID, p.CreatorARN)
	}
	keyID := uuid.NewString()
	arn := KeyARN(DefaultKMSRegion, p.AccountID, keyID)
	created := nowRFC3339()
	_, err = tx.Exec(
		`INSERT INTO kms_keys
		 (key_id, account_id, arn, key_state, key_usage, key_spec, sealed_material, key_policy, creation_date, deletion_date, key_rotation_enabled,
		  last_rotation_date, rotation_period_days)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, '', ?)`,
		keyID, p.AccountID, arn, KeyStateEnabled, usage, spec, sealed, policy, created,
		DefaultLabRotationPeriodDays,
	)
	if err != nil {
		return Key{}, fmt.Errorf("create key: %w", err)
	}
	return Key{
		KeyID:        keyID,
		AccountID:    p.AccountID,
		ARN:          arn,
		KeyState:     KeyStateEnabled,
		KeyUsage:     usage,
		KeySpec:      spec,
		KeyPolicy:    policy,
		CreationDate: created,
	}, nil
}

func generateKeyMaterial(keyUsage, keySpec string) (usage, spec string, material []byte, err error) {
	usage = strings.TrimSpace(keyUsage)
	spec = strings.TrimSpace(keySpec)
	// KeySpec/CustomerMasterKeySpec RSA_2048 without KeyUsage implies SIGN_VERIFY lab keys.
	if spec == KeySpecRSA2048 && usage == "" {
		usage = KeyUsageSignVerify
	}
	if usage == "" {
		usage = KeyUsageEncryptDecrypt
	}
	if spec == "" {
		if usage == KeyUsageSignVerify {
			spec = KeySpecRSA2048
		} else {
			spec = KeySpecSymmetricDefault
		}
	}

	switch usage {
	case KeyUsageEncryptDecrypt:
		if spec != KeySpecSymmetricDefault {
			return "", "", nil, fmt.Errorf("create key: %w: ENCRYPT_DECRYPT requires SYMMETRIC_DEFAULT", ErrUnsupportedKeySpec)
		}
		material = make([]byte, cmkMaterialSize)
		if _, err := io.ReadFull(rand.Reader, material); err != nil {
			return "", "", nil, fmt.Errorf("create key: generate material: %w", err)
		}
		return usage, spec, material, nil
	case KeyUsageSignVerify:
		if spec != KeySpecRSA2048 {
			return "", "", nil, fmt.Errorf("create key: %w: SIGN_VERIFY requires RSA_2048", ErrUnsupportedKeySpec)
		}
		priv, genErr := rsa.GenerateKey(rand.Reader, rsa2048Bits)
		if genErr != nil {
			return "", "", nil, fmt.Errorf("create key: generate rsa: %w", genErr)
		}
		pkcs8, marshalErr := x509.MarshalPKCS8PrivateKey(priv)
		if marshalErr != nil {
			return "", "", nil, fmt.Errorf("create key: marshal pkcs8: %w", marshalErr)
		}
		return usage, spec, pkcs8, nil
	default:
		return "", "", nil, fmt.Errorf("create key: unsupported KeyUsage %q", usage)
	}
}

func normalizeStoredKeySpec(spec, usage string) string {
	spec = strings.TrimSpace(spec)
	if spec != "" {
		return spec
	}
	if usage == KeyUsageSignVerify {
		return KeySpecRSA2048
	}
	return KeySpecSymmetricDefault
}

func normalizeAliasName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return name
	}
	if strings.HasPrefix(name, "arn:aws:kms:") {
		parts := strings.Split(name, ":")
		if len(parts) >= 6 && strings.HasPrefix(parts[5], "alias/") {
			return "alias/" + strings.TrimPrefix(parts[5], "alias/")
		}
	}
	if !strings.HasPrefix(name, "alias/") {
		return "alias/" + name
	}
	return name
}

// CreateGrant stores a grant on a CMK.
func (s *Store) CreateGrant(accountID, keyID, granteePrincipal, retiringPrincipal string, operations []string, name string) (Grant, error) {
	return s.CreateGrantWithConstraints(accountID, keyID, granteePrincipal, retiringPrincipal, operations, name, GrantConstraints{})
}

// CreateGrantWithConstraints stores a grant with optional EncryptionContext constraints.
func (s *Store) CreateGrantWithConstraints(accountID, keyID, granteePrincipal, retiringPrincipal string, operations []string, name string, constraints GrantConstraints) (Grant, error) {
	if _, err := s.GetKey(keyID); err != nil {
		return Grant{}, fmt.Errorf("create grant: %w", err)
	}
	if len(operations) == 0 {
		return Grant{}, fmt.Errorf("create grant: operations required")
	}
	if strings.TrimSpace(granteePrincipal) == "" {
		return Grant{}, fmt.Errorf("create grant: grantee principal required")
	}
	opsJSON, err := json.Marshal(operations)
	if err != nil {
		return Grant{}, fmt.Errorf("create grant: marshal operations: %w", err)
	}
	constraintsJSON := ""
	if len(constraints.EncryptionContextEquals) > 0 || len(constraints.EncryptionContextSubset) > 0 {
		raw, mErr := json.Marshal(constraints)
		if mErr != nil {
			return Grant{}, fmt.Errorf("create grant: marshal constraints: %w", mErr)
		}
		constraintsJSON = string(raw)
	}
	grantID := uuid.NewString()
	retiring := sql.NullString{}
	if strings.TrimSpace(retiringPrincipal) != "" {
		retiring = sql.NullString{String: retiringPrincipal, Valid: true}
	}
	nameVal := sql.NullString{}
	if strings.TrimSpace(name) != "" {
		nameVal = sql.NullString{String: name, Valid: true}
	}
	_, err = s.db.Exec(
		`INSERT INTO kms_grants
		 (grant_id, key_id, account_id, grantee_principal, retiring_principal, operations, name, constraints_json)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		grantID, keyID, accountID, granteePrincipal, retiring, string(opsJSON), nameVal, constraintsJSON,
	)
	if err != nil {
		return Grant{}, fmt.Errorf("create grant: %w", err)
	}
	return Grant{
		GrantID:           grantID,
		KeyID:             keyID,
		AccountID:         accountID,
		GranteePrincipal:  granteePrincipal,
		RetiringPrincipal: retiringPrincipal,
		Operations:        append([]string(nil), operations...),
		Name:              name,
		Constraints:       constraints,
	}, nil
}

// ListGrants returns grants for a key.
func (s *Store) ListGrants(keyID string) ([]Grant, error) {
	rows, err := s.db.Query(
		`SELECT grant_id, key_id, account_id, grantee_principal, retiring_principal, operations, name, constraints_json
		 FROM kms_grants WHERE key_id = ? ORDER BY grant_id`,
		keyID,
	)
	if err != nil {
		return nil, fmt.Errorf("list grants %s: %w", keyID, err)
	}
	defer rows.Close()

	var out []Grant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, fmt.Errorf("list grants %s: %w", keyID, err)
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list grants %s: %w", keyID, err)
	}
	if out == nil {
		out = []Grant{}
	}
	return out, nil
}

type grantScanner interface {
	Scan(dest ...any) error
}

func scanGrant(row grantScanner) (Grant, error) {
	var (
		g           Grant
		retiring    sql.NullString
		name        sql.NullString
		opsRaw      string
		constraints string
	)
	if err := row.Scan(&g.GrantID, &g.KeyID, &g.AccountID, &g.GranteePrincipal, &retiring, &opsRaw, &name, &constraints); err != nil {
		return Grant{}, err
	}
	if retiring.Valid {
		g.RetiringPrincipal = retiring.String
	}
	if name.Valid {
		g.Name = name.String
	}
	if err := json.Unmarshal([]byte(opsRaw), &g.Operations); err != nil {
		return Grant{}, fmt.Errorf("parse operations: %w", err)
	}
	if g.Operations == nil {
		g.Operations = []string{}
	}
	if strings.TrimSpace(constraints) != "" {
		if err := json.Unmarshal([]byte(constraints), &g.Constraints); err != nil {
			return Grant{}, fmt.Errorf("parse constraints: %w", err)
		}
	}
	return g, nil
}

// GrantKeyID returns the CMK a grant belongs to, so authorization can be
// evaluated against that key's policy rather than a bare wildcard.
func (s *Store) GrantKeyID(grantID string) (string, error) {
	grantID = strings.TrimSpace(grantID)
	if grantID == "" {
		return "", sql.ErrNoRows
	}
	var keyID string
	if err := s.db.QueryRow(`SELECT key_id FROM kms_grants WHERE grant_id = ?`, grantID).Scan(&keyID); err != nil {
		return "", err
	}
	return keyID, nil
}

// RetireGrant removes a grant when the caller is the retiring principal, or
// the grantee and the grant operations include RetireGrant.
func (s *Store) RetireGrant(grantID, callerARN string) error {
	var grantee, retiring sql.NullString
	var opsRaw string
	err := s.db.QueryRow(
		`SELECT grantee_principal, retiring_principal, operations FROM kms_grants WHERE grant_id = ?`,
		grantID,
	).Scan(&grantee, &retiring, &opsRaw)
	if err != nil {
		return err
	}
	if retiring.Valid && retiring.String == callerARN {
		return s.deleteGrant(grantID)
	}
	if !grantee.Valid || grantee.String != callerARN {
		return fmt.Errorf("retire grant %s: caller not authorized to retire", grantID)
	}
	var ops []string
	if err := json.Unmarshal([]byte(opsRaw), &ops); err != nil {
		return fmt.Errorf("retire grant %s: operations: %w", grantID, err)
	}
	for _, op := range ops {
		if strings.EqualFold(op, "RetireGrant") {
			return s.deleteGrant(grantID)
		}
	}
	return fmt.Errorf("retire grant %s: grant does not allow RetireGrant", grantID)
}

// RevokeGrant removes a grant by id (key owner path). Prefer RevokeGrantOnKey.
func (s *Store) RevokeGrant(grantID string) error {
	return s.deleteGrant(grantID)
}

// RevokeGrantOnKey removes a grant only when it belongs to keyID.
func (s *Store) RevokeGrantOnKey(keyID, grantID string) error {
	keyID = strings.TrimSpace(keyID)
	grantID = strings.TrimSpace(grantID)
	if keyID == "" || grantID == "" {
		return sql.ErrNoRows
	}
	res, err := s.db.Exec(`DELETE FROM kms_grants WHERE grant_id = ? AND key_id = ?`, grantID, keyID)
	if err != nil {
		return fmt.Errorf("delete grant %s: %w", grantID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete grant %s: %w", grantID, err)
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) deleteGrant(grantID string) error {
	res, err := s.db.Exec(`DELETE FROM kms_grants WHERE grant_id = ?`, grantID)
	if err != nil {
		return fmt.Errorf("delete grant %s: %w", grantID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete grant %s: %w", grantID, err)
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// FindMatchingGrant reports whether a grant on keyID allows principalARN the given operation
// under the request EncryptionContext (Constraints.EncryptionContextEquals / Subset).
// operation may be "Encrypt" or "kms:Encrypt".
func (s *Store) FindMatchingGrant(keyID, principalARN, operation string) (bool, error) {
	return s.FindMatchingGrantWithContext(keyID, principalARN, operation, nil)
}

// FindMatchingGrantWithContext is FindMatchingGrant with EncryptionContext for grant Constraints.
func (s *Store) FindMatchingGrantWithContext(keyID, principalARN, operation string, encCtx map[string]string) (bool, error) {
	grants, err := s.ListGrants(keyID)
	if err != nil {
		return false, err
	}
	want := normalizeGrantOp(operation)
	for _, g := range grants {
		if g.GranteePrincipal != principalARN {
			continue
		}
		opOK := false
		for _, op := range g.Operations {
			if normalizeGrantOp(op) == want {
				opOK = true
				break
			}
		}
		if !opOK {
			continue
		}
		if !grantConstraintsAllow(g.Constraints, encCtx) {
			continue
		}
		return true, nil
	}
	return false, nil
}

func grantConstraintsAllow(c GrantConstraints, encCtx map[string]string) bool {
	if len(c.EncryptionContextEquals) == 0 && len(c.EncryptionContextSubset) == 0 {
		return true
	}
	if encCtx == nil {
		encCtx = map[string]string{}
	}
	if len(c.EncryptionContextEquals) > 0 {
		if len(encCtx) != len(c.EncryptionContextEquals) {
			return false
		}
		for k, v := range c.EncryptionContextEquals {
			if encCtx[k] != v {
				return false
			}
		}
	}
	for k, v := range c.EncryptionContextSubset {
		if encCtx[k] != v {
			return false
		}
	}
	return true
}

func normalizeGrantOp(op string) string {
	op = strings.TrimSpace(op)
	if i := strings.Index(op, ":"); i >= 0 {
		op = op[i+1:]
	}
	return op
}
