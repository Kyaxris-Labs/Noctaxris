package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	ErrCognitoIdentityNotFound   = errors.New("ResourceNotFoundException")
	ErrCognitoIdentityBadRequest = errors.New("InvalidParameterException")
)

const cognitoIdentitySchema = `
CREATE TABLE IF NOT EXISTS cognito_identity_pools (
  account_id TEXT NOT NULL,
  region TEXT NOT NULL,
  identity_pool_id TEXT NOT NULL,
  identity_pool_name TEXT NOT NULL,
  allow_unauth INTEGER NOT NULL DEFAULT 0,
  auth_role_arn TEXT NOT NULL DEFAULT '',
  unauth_role_arn TEXT NOT NULL DEFAULT '',
  providers_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  PRIMARY KEY (identity_pool_id)
);
CREATE INDEX IF NOT EXISTS idx_cognito_identity_pools_account
  ON cognito_identity_pools(account_id, created_at, identity_pool_id);
CREATE TABLE IF NOT EXISTS cognito_identities (
  identity_id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  identity_pool_id TEXT NOT NULL,
  login_provider TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_cognito_identity_login
  ON cognito_identities(identity_pool_id, login_provider, subject)
  WHERE subject <> '';
CREATE INDEX IF NOT EXISTS idx_cognito_identities_pool
  ON cognito_identities(identity_pool_id);
`

// CognitoIdentityProvider is a user-pool login accepted by an identity pool.
type CognitoIdentityProvider struct {
	ProviderName string
	ClientID     string
}

// CognitoIdentityPool is an identity pool and the roles it may mint.
type CognitoIdentityPool struct {
	AccountID      string
	Region         string
	IdentityPoolID string
	Name           string
	AllowUnauth    bool
	AuthRoleARN    string
	UnauthRoleARN  string
	Providers      []CognitoIdentityProvider
	CreatedAt      int64
	ARN            string
}

// CognitoIdentity is one identity id bound to a pool, and optionally a login subject.
type CognitoIdentity struct {
	IdentityID     string
	AccountID      string
	IdentityPoolID string
	LoginProvider  string
	Subject        string
	CreatedAt      int64
}

// EnsureCognitoIdentitySchema creates identity pool tables if missing.
func EnsureCognitoIdentitySchema(db *sql.DB) error {
	if db == nil {
		return fmt.Errorf("ensure cognito identity schema: db is nil")
	}
	if _, err := db.Exec(cognitoIdentitySchema); err != nil {
		return fmt.Errorf("ensure cognito identity schema: %w", err)
	}
	return nil
}

// EnsureCognitoIdentitySchema ensures identity pool tables on an open store.
func (s *Store) EnsureCognitoIdentitySchema() error {
	return EnsureCognitoIdentitySchema(s.db)
}

// CognitoIdentityPoolARN builds arn:aws:cognito-identity:REGION:ACCOUNT:identitypool/POOL_ID.
func CognitoIdentityPoolARN(region, accountID, poolID string) string {
	if region == "" {
		region = DefaultCognitoRegion
	}
	return fmt.Sprintf("arn:aws:cognito-identity:%s:%s:identitypool/%s", region, accountID, poolID)
}

// AccessKeyCount returns the number of stored access key rows.
func (s *Store) AccessKeyCount() (int, error) {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM access_keys`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count access keys: %w", err)
	}
	return n, nil
}

// CreateCognitoIdentityPool inserts a pool. AllowUnauth is stored as given (false when omitted by the caller).
func (s *Store) CreateCognitoIdentityPool(
	accountID, region, name string,
	allowUnauth bool,
	authRoleARN, unauthRoleARN string,
	providers []CognitoIdentityProvider,
) (CognitoIdentityPool, error) {
	name = strings.TrimSpace(name)
	if err := validateCognitoIdentityPoolName(name); err != nil {
		return CognitoIdentityPool{}, err
	}
	if region == "" {
		region = DefaultCognitoRegion
	}
	if providers == nil {
		providers = []CognitoIdentityProvider{}
	}
	rawProviders, err := json.Marshal(providers)
	if err != nil {
		return CognitoIdentityPool{}, fmt.Errorf("marshal identity providers: %w", err)
	}
	id := region + ":" + uuid.NewString()
	now := time.Now().UTC().UnixMilli()
	allow := 0
	if allowUnauth {
		allow = 1
	}
	_, err = s.db.Exec(
		`INSERT INTO cognito_identity_pools
		 (account_id, region, identity_pool_id, identity_pool_name, allow_unauth,
		  auth_role_arn, unauth_role_arn, providers_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		accountID, region, id, name, allow,
		strings.TrimSpace(authRoleARN), strings.TrimSpace(unauthRoleARN), string(rawProviders), now,
	)
	if err != nil {
		return CognitoIdentityPool{}, fmt.Errorf("insert identity pool: %w", err)
	}
	return s.GetCognitoIdentityPoolByID(id)
}

// GetCognitoIdentityPoolByID loads a pool by id across accounts.
func (s *Store) GetCognitoIdentityPoolByID(identityPoolID string) (CognitoIdentityPool, error) {
	identityPoolID = strings.TrimSpace(identityPoolID)
	if identityPoolID == "" {
		return CognitoIdentityPool{}, fmt.Errorf("%w: IdentityPoolId is required", ErrCognitoIdentityBadRequest)
	}
	var p CognitoIdentityPool
	var allow int
	var providersJSON string
	err := s.db.QueryRow(
		`SELECT account_id, region, identity_pool_id, identity_pool_name, allow_unauth,
		        auth_role_arn, unauth_role_arn, providers_json, created_at
		 FROM cognito_identity_pools WHERE identity_pool_id = ?`,
		identityPoolID,
	).Scan(&p.AccountID, &p.Region, &p.IdentityPoolID, &p.Name, &allow,
		&p.AuthRoleARN, &p.UnauthRoleARN, &providersJSON, &p.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return CognitoIdentityPool{}, ErrCognitoIdentityNotFound
	}
	if err != nil {
		return CognitoIdentityPool{}, fmt.Errorf("get identity pool: %w", err)
	}
	p.AllowUnauth = allow == 1
	p.ARN = CognitoIdentityPoolARN(p.Region, p.AccountID, p.IdentityPoolID)
	if err := json.Unmarshal([]byte(providersJSON), &p.Providers); err != nil {
		return CognitoIdentityPool{}, fmt.Errorf("decode identity providers: %w", err)
	}
	if p.Providers == nil {
		p.Providers = []CognitoIdentityProvider{}
	}
	return p, nil
}

// DescribeCognitoIdentityPool loads a pool owned by accountID.
func (s *Store) DescribeCognitoIdentityPool(accountID, identityPoolID string) (CognitoIdentityPool, error) {
	p, err := s.GetCognitoIdentityPoolByID(identityPoolID)
	if err != nil {
		return CognitoIdentityPool{}, err
	}
	if p.AccountID != accountID {
		return CognitoIdentityPool{}, ErrCognitoIdentityNotFound
	}
	return p, nil
}

// ListCognitoIdentityPools lists pools for an account. next is the next offset, or 0 when done.
func (s *Store) ListCognitoIdentityPools(accountID string, limit, offset int) ([]CognitoIdentityPool, int, error) {
	if limit <= 0 {
		return nil, 0, fmt.Errorf("%w: MaxResults must be between 1 and 60", ErrCognitoIdentityBadRequest)
	}
	if offset < 0 {
		return nil, 0, fmt.Errorf("%w: NextToken is invalid", ErrCognitoIdentityBadRequest)
	}
	rows, err := s.db.Query(
		`SELECT identity_pool_id FROM cognito_identity_pools
		 WHERE account_id = ?
		 ORDER BY created_at, identity_pool_id
		 LIMIT ? OFFSET ?`,
		accountID, limit, offset,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("list identity pools: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, 0, fmt.Errorf("list identity pools scan: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("list identity pools: %w", err)
	}
	out := make([]CognitoIdentityPool, 0, len(ids))
	for _, id := range ids {
		p, err := s.GetCognitoIdentityPoolByID(id)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, p)
	}
	next := 0
	if len(out) == limit {
		next = offset + limit
	}
	return out, next, nil
}

// SetCognitoIdentityPoolRoles replaces the authenticated and unauthenticated role ARNs.
func (s *Store) SetCognitoIdentityPoolRoles(accountID, identityPoolID, authRoleARN, unauthRoleARN string) (CognitoIdentityPool, error) {
	p, err := s.DescribeCognitoIdentityPool(accountID, identityPoolID)
	if err != nil {
		return CognitoIdentityPool{}, err
	}
	_, err = s.db.Exec(
		`UPDATE cognito_identity_pools SET auth_role_arn = ?, unauth_role_arn = ?
		 WHERE account_id = ? AND identity_pool_id = ?`,
		strings.TrimSpace(authRoleARN), strings.TrimSpace(unauthRoleARN), accountID, p.IdentityPoolID,
	)
	if err != nil {
		return CognitoIdentityPool{}, fmt.Errorf("set identity pool roles: %w", err)
	}
	return s.GetCognitoIdentityPoolByID(p.IdentityPoolID)
}

// DeleteCognitoIdentityPool removes a pool and its identities.
func (s *Store) DeleteCognitoIdentityPool(accountID, identityPoolID string) error {
	p, err := s.DescribeCognitoIdentityPool(accountID, identityPoolID)
	if err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM cognito_identities WHERE identity_pool_id = ?`, p.IdentityPoolID); err != nil {
		return fmt.Errorf("delete identities: %w", err)
	}
	if _, err := s.db.Exec(
		`DELETE FROM cognito_identity_pools WHERE account_id = ? AND identity_pool_id = ?`,
		accountID, p.IdentityPoolID,
	); err != nil {
		return fmt.Errorf("delete identity pool: %w", err)
	}
	return nil
}

// CreateCognitoUnauthIdentity allocates a new identity id with no login subject.
func (s *Store) CreateCognitoUnauthIdentity(pool CognitoIdentityPool) (CognitoIdentity, error) {
	return s.insertCognitoIdentity(pool, "", "")
}

// BindCognitoIdentity returns the identity id already bound to provider+subject, or creates one.
func (s *Store) BindCognitoIdentity(pool CognitoIdentityPool, provider, subject string) (CognitoIdentity, error) {
	provider = strings.TrimSpace(provider)
	subject = strings.TrimSpace(subject)
	if provider == "" || subject == "" {
		return CognitoIdentity{}, fmt.Errorf("%w: login subject required", ErrCognitoIdentityBadRequest)
	}
	existing, err := s.findCognitoIdentityBinding(pool.IdentityPoolID, provider, subject)
	if err == nil {
		return existing, nil
	}
	if !errors.Is(err, ErrCognitoIdentityNotFound) {
		return CognitoIdentity{}, err
	}
	ident, err := s.insertCognitoIdentity(pool, provider, subject)
	if err == nil {
		return ident, nil
	}
	if strings.Contains(strings.ToLower(err.Error()), "unique") {
		return s.findCognitoIdentityBinding(pool.IdentityPoolID, provider, subject)
	}
	return CognitoIdentity{}, err
}

// GetCognitoIdentity loads an identity by id.
func (s *Store) GetCognitoIdentity(identityID string) (CognitoIdentity, error) {
	identityID = strings.TrimSpace(identityID)
	if identityID == "" {
		return CognitoIdentity{}, fmt.Errorf("%w: IdentityId is required", ErrCognitoIdentityBadRequest)
	}
	var ident CognitoIdentity
	err := s.db.QueryRow(
		`SELECT identity_id, account_id, identity_pool_id, login_provider, subject, created_at
		 FROM cognito_identities WHERE identity_id = ?`,
		identityID,
	).Scan(&ident.IdentityID, &ident.AccountID, &ident.IdentityPoolID, &ident.LoginProvider, &ident.Subject, &ident.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return CognitoIdentity{}, ErrCognitoIdentityNotFound
	}
	if err != nil {
		return CognitoIdentity{}, fmt.Errorf("get identity: %w", err)
	}
	return ident, nil
}

func (s *Store) findCognitoIdentityBinding(poolID, provider, subject string) (CognitoIdentity, error) {
	var id string
	err := s.db.QueryRow(
		`SELECT identity_id FROM cognito_identities
		 WHERE identity_pool_id = ? AND login_provider = ? AND subject = ?`,
		poolID, provider, subject,
	).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return CognitoIdentity{}, ErrCognitoIdentityNotFound
	}
	if err != nil {
		return CognitoIdentity{}, fmt.Errorf("find identity binding: %w", err)
	}
	return s.GetCognitoIdentity(id)
}

func (s *Store) insertCognitoIdentity(pool CognitoIdentityPool, provider, subject string) (CognitoIdentity, error) {
	if pool.IdentityPoolID == "" || pool.Region == "" || pool.AccountID == "" {
		return CognitoIdentity{}, fmt.Errorf("%w: identity pool required", ErrCognitoIdentityBadRequest)
	}
	id := pool.Region + ":" + uuid.NewString()
	now := time.Now().UTC().UnixMilli()
	_, err := s.db.Exec(
		`INSERT INTO cognito_identities
		 (identity_id, account_id, identity_pool_id, login_provider, subject, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		id, pool.AccountID, pool.IdentityPoolID, provider, subject, now,
	)
	if err != nil {
		return CognitoIdentity{}, fmt.Errorf("insert identity: %w", err)
	}
	return s.GetCognitoIdentity(id)
}

func validateCognitoIdentityPoolName(name string) error {
	if name == "" || len(name) > 128 {
		return fmt.Errorf("%w: IdentityPoolName is required", ErrCognitoIdentityBadRequest)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return fmt.Errorf("%w: IdentityPoolName is invalid", ErrCognitoIdentityBadRequest)
		}
	}
	return nil
}
