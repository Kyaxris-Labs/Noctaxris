package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	SSMDocumentTypeCommand  = "Command"
	SSMDocumentFormatJSON   = "JSON"
	SSMDocumentStatusActive = "Active"
	SSMDocumentOwnerAmazon  = "Amazon"
	ssmDocumentMaxContent   = 64 * 1024
)

const ssmBuiltinRunShellContent = `{
  "schemaVersion": "2.2",
  "description": "Run a shell script",
  "parameters": {
    "commands": {
      "type": "StringList"
    }
  },
  "mainSteps": [
    {
      "action": "aws:runShellScript",
      "name": "runShellScript",
      "inputs": {
        "runCommand": ["{{ commands }}"]
      }
    }
  ]
}`

const ssmBuiltinCreatedAt = "2020-01-01T00:00:00Z"

var (
	ErrSSMDocumentNotFound = errors.New("InvalidDocument")
	ErrSSMDocumentExists   = errors.New("DocumentAlreadyExists")
	ErrSSMBuiltinDocument  = errors.New("builtin document")
)

const ssmDocumentSchema = `
CREATE TABLE IF NOT EXISTS ssm_documents (
  account_id TEXT NOT NULL,
  region TEXT NOT NULL,
  name TEXT NOT NULL,
  document_version TEXT NOT NULL DEFAULT '1',
  document_type TEXT NOT NULL DEFAULT 'Command',
  document_format TEXT NOT NULL DEFAULT 'JSON',
  status TEXT NOT NULL DEFAULT 'Active',
  content TEXT NOT NULL,
  owner TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  PRIMARY KEY (account_id, region, name)
);
`

// SSMDocument is a stored Command document. AWS-RunShellScript is synthesized
// and is not a table row.
type SSMDocument struct {
	Name            string
	DocumentVersion string
	DocumentType    string
	DocumentFormat  string
	Status          string
	Content         string
	Owner           string
	CreatedAt       string
	Region          string
	Builtin         bool
}

// EnsureSSMDocumentSchema creates the document table if missing.
func EnsureSSMDocumentSchema(db *sql.DB) error {
	if db == nil {
		return fmt.Errorf("ensure ssm document schema: db is nil")
	}
	if _, err := db.Exec(ssmDocumentSchema); err != nil {
		return fmt.Errorf("ensure ssm document schema: %w", err)
	}
	return nil
}

// ValidateSSMDocumentContent checks the Command document JSON shape.
func ValidateSSMDocumentContent(content string) error {
	_, err := SSMDocumentShellCommands(content)
	return err
}

// SSMDocumentShellCommands returns inputs.runCommand strings from
// aws:runShellScript steps, in document order.
func SSMDocumentShellCommands(content string) ([]string, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return nil, fmt.Errorf("InvalidDocumentContent: Content is required")
	}
	if len(content) > ssmDocumentMaxContent {
		return nil, fmt.Errorf("InvalidDocumentContent: Content exceeds %d bytes", ssmDocumentMaxContent)
	}
	var doc struct {
		Parameters json.RawMessage `json:"parameters"`
		MainSteps  json.RawMessage `json:"mainSteps"`
	}
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil, fmt.Errorf("InvalidDocumentContent: Content must be JSON")
	}
	if err := validateSSMDocumentParameters(doc.Parameters); err != nil {
		return nil, err
	}
	if len(doc.MainSteps) == 0 || string(doc.MainSteps) == "null" {
		return nil, fmt.Errorf("InvalidDocumentContent: mainSteps array is required")
	}
	var steps []struct {
		Action string `json:"action"`
		Type   string `json:"type"`
		Inputs struct {
			RunCommand []string `json:"runCommand"`
		} `json:"inputs"`
	}
	if err := json.Unmarshal(doc.MainSteps, &steps); err != nil {
		return nil, fmt.Errorf("InvalidDocumentContent: mainSteps must be an array of steps with inputs.runCommand strings")
	}
	var cmds []string
	for _, step := range steps {
		kind := strings.TrimSpace(step.Action)
		if kind == "" {
			kind = strings.TrimSpace(step.Type)
		}
		if kind != "aws:runShellScript" {
			continue
		}
		if step.Inputs.RunCommand == nil {
			return nil, fmt.Errorf("InvalidDocumentContent: aws:runShellScript inputs.runCommand is required")
		}
		cmds = append(cmds, step.Inputs.RunCommand...)
	}
	if len(cmds) == 0 {
		return nil, fmt.Errorf("InvalidDocumentContent: an aws:runShellScript step with inputs.runCommand is required")
	}
	return cmds, nil
}

func validateSSMDocumentParameters(raw json.RawMessage) error {
	if len(raw) == 0 || string(raw) == "null" {
		return fmt.Errorf("InvalidDocumentContent: parameters object is required")
	}
	var params map[string]struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return fmt.Errorf("InvalidDocumentContent: parameters must be an object")
	}
	if params == nil {
		return fmt.Errorf("InvalidDocumentContent: parameters object is required")
	}
	for name, p := range params {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("InvalidDocumentContent: parameter name is required")
		}
		switch p.Type {
		case ParamTypeString, ParamTypeStringList:
		default:
			return fmt.Errorf("InvalidDocumentContent: parameter %s type must be String or StringList", name)
		}
	}
	return nil
}

func validSSMDocumentName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '_' || r == '.' || r == '-':
		default:
			return false
		}
	}
	return true
}

func builtinSSMDocument(region string) SSMDocument {
	if region == "" {
		region = DefaultSSMRegion
	}
	return SSMDocument{
		Name:            SSMDocumentRunShellScript,
		DocumentVersion: "1",
		DocumentType:    SSMDocumentTypeCommand,
		DocumentFormat:  SSMDocumentFormatJSON,
		Status:          SSMDocumentStatusActive,
		Content:         ssmBuiltinRunShellContent,
		Owner:           SSMDocumentOwnerAmazon,
		CreatedAt:       ssmBuiltinCreatedAt,
		Region:          region,
		Builtin:         true,
	}
}

// CreateSSMDocument stores a Command document. AWS-RunShellScript cannot be created.
func (s *Store) CreateSSMDocument(accountID, region, name, content, owner string) (SSMDocument, error) {
	if strings.TrimSpace(accountID) == "" {
		return SSMDocument{}, fmt.Errorf("create ssm document: account id required")
	}
	if region == "" {
		region = DefaultSSMRegion
	}
	name = strings.TrimSpace(name)
	if name == SSMDocumentRunShellScript {
		return SSMDocument{}, ErrSSMDocumentExists
	}
	if !validSSMDocumentName(name) {
		return SSMDocument{}, fmt.Errorf("ValidationException: invalid document name")
	}
	content = strings.TrimSpace(content)
	if err := ValidateSSMDocumentContent(content); err != nil {
		return SSMDocument{}, err
	}
	if strings.TrimSpace(owner) == "" {
		owner = accountID
	}
	doc := SSMDocument{
		Name:            name,
		DocumentVersion: "1",
		DocumentType:    SSMDocumentTypeCommand,
		DocumentFormat:  SSMDocumentFormatJSON,
		Status:          SSMDocumentStatusActive,
		Content:         content,
		Owner:           owner,
		CreatedAt:       nowRFC3339(),
		Region:          region,
	}
	_, err := s.db.Exec(
		`INSERT INTO ssm_documents (
			account_id, region, name, document_version, document_type, document_format,
			status, content, owner, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		accountID, region, doc.Name, doc.DocumentVersion, doc.DocumentType, doc.DocumentFormat,
		doc.Status, doc.Content, doc.Owner, doc.CreatedAt,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return SSMDocument{}, ErrSSMDocumentExists
		}
		return SSMDocument{}, fmt.Errorf("create ssm document: %w", err)
	}
	return doc, nil
}

// GetSSMDocument returns a custom document or the AWS-RunShellScript built-in.
func (s *Store) GetSSMDocument(accountID, region, name string) (SSMDocument, error) {
	if region == "" {
		region = DefaultSSMRegion
	}
	name = strings.TrimSpace(name)
	if name == SSMDocumentRunShellScript {
		return builtinSSMDocument(region), nil
	}
	if strings.TrimSpace(accountID) == "" || name == "" {
		return SSMDocument{}, ErrSSMDocumentNotFound
	}
	var doc SSMDocument
	err := s.db.QueryRow(
		`SELECT name, document_version, document_type, document_format, status, content, owner, created_at
		 FROM ssm_documents WHERE account_id = ? AND region = ? AND name = ?`,
		accountID, region, name,
	).Scan(
		&doc.Name, &doc.DocumentVersion, &doc.DocumentType, &doc.DocumentFormat,
		&doc.Status, &doc.Content, &doc.Owner, &doc.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SSMDocument{}, ErrSSMDocumentNotFound
		}
		return SSMDocument{}, fmt.Errorf("get ssm document: %w", err)
	}
	doc.Region = region
	return doc, nil
}

// ListSSMDocuments returns the built-in document plus documents in the account.
func (s *Store) ListSSMDocuments(accountID, region string) ([]SSMDocument, error) {
	if region == "" {
		region = DefaultSSMRegion
	}
	out := []SSMDocument{builtinSSMDocument(region)}
	if strings.TrimSpace(accountID) == "" {
		return out, nil
	}
	rows, err := s.db.Query(
		`SELECT name, document_version, document_type, document_format, status, content, owner, created_at
		 FROM ssm_documents WHERE account_id = ? AND region = ? ORDER BY name`,
		accountID, region,
	)
	if err != nil {
		return nil, fmt.Errorf("list ssm documents: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var doc SSMDocument
		if err := rows.Scan(
			&doc.Name, &doc.DocumentVersion, &doc.DocumentType, &doc.DocumentFormat,
			&doc.Status, &doc.Content, &doc.Owner, &doc.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("list ssm documents: %w", err)
		}
		doc.Region = region
		out = append(out, doc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list ssm documents: %w", err)
	}
	return out, nil
}

// DeleteSSMDocument removes a custom document. The built-in cannot be deleted.
func (s *Store) DeleteSSMDocument(accountID, region, name string) error {
	if region == "" {
		region = DefaultSSMRegion
	}
	name = strings.TrimSpace(name)
	if name == SSMDocumentRunShellScript {
		return ErrSSMBuiltinDocument
	}
	if strings.TrimSpace(accountID) == "" || name == "" {
		return ErrSSMDocumentNotFound
	}
	res, err := s.db.Exec(
		`DELETE FROM ssm_documents WHERE account_id = ? AND region = ? AND name = ?`,
		accountID, region, name,
	)
	if err != nil {
		return fmt.Errorf("delete ssm document: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete ssm document: %w", err)
	}
	if n == 0 {
		return ErrSSMDocumentNotFound
	}
	return nil
}
