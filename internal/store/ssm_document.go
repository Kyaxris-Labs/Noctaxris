package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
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
	if _, err := parseSSMDocumentParameters(raw); err != nil {
		return err
	}
	return nil
}

// ssmDocumentParameter is one declared Command document parameter.
type ssmDocumentParameter struct {
	name       string
	typ        string
	values     []string
	hasDefault bool
}

// ssmDocParamToken matches {{Name}} and {{ Name }}. It does not match
// {{ssm:name}} or {{ssm-secure:name}}, which contain a colon.
var ssmDocParamToken = regexp.MustCompile(`\{\{\s*([A-Za-z][A-Za-z0-9_-]*)\s*\}\}`)

// ApplySSMDocumentParameters replaces declared {{Name}} placeholders with the
// SendCommand parameter values, or the document default when the caller omits
// the name. A StringList that is the entire runCommand line expands to one
// line per value. A StringList inside a longer line is joined with commas.
// Inserted values are literal and are not scanned again. Parameter Store
// references are left for a later pass.
func ApplySSMDocumentParameters(commands []string, content string, provided map[string][]string) ([]string, error) {
	var doc struct {
		Parameters json.RawMessage `json:"parameters"`
	}
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil, fmt.Errorf("InvalidDocumentContent: Content must be JSON")
	}
	spec, err := parseSSMDocumentParameters(doc.Parameters)
	if err != nil {
		return nil, err
	}
	resolved, err := resolveSSMDocumentParameters(spec, provided, referencedSSMDocumentParameters(commands))
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(commands))
	for _, cmd := range commands {
		if name, whole := ssmWholeDocumentParameter(cmd); whole {
			param, ok := resolved[name]
			if !ok {
				out = append(out, cmd)
				continue
			}
			if param.typ == ParamTypeStringList {
				out = append(out, param.values...)
				continue
			}
			out = append(out, param.values[0])
			continue
		}
		replaced := ssmDocParamToken.ReplaceAllStringFunc(cmd, func(match string) string {
			parts := ssmDocParamToken.FindStringSubmatch(match)
			if len(parts) != 2 {
				return match
			}
			param, ok := resolved[parts[1]]
			if !ok {
				return match
			}
			if param.typ == ParamTypeStringList {
				return strings.Join(param.values, ",")
			}
			return param.values[0]
		})
		out = append(out, replaced)
	}
	return out, nil
}

func ssmWholeDocumentParameter(cmd string) (string, bool) {
	cmd = strings.TrimSpace(cmd)
	loc := ssmDocParamToken.FindStringSubmatchIndex(cmd)
	if loc == nil || loc[0] != 0 || loc[1] != len(cmd) {
		return "", false
	}
	return cmd[loc[2]:loc[3]], true
}

func parseSSMDocumentParameters(raw json.RawMessage) (map[string]ssmDocumentParameter, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, fmt.Errorf("InvalidDocumentContent: parameters object is required")
	}
	var params map[string]struct {
		Type    string          `json:"type"`
		Default json.RawMessage `json:"default"`
	}
	if err := json.Unmarshal(raw, &params); err != nil || params == nil {
		return nil, fmt.Errorf("InvalidDocumentContent: parameters must be an object")
	}
	out := make(map[string]ssmDocumentParameter, len(params))
	for name, p := range params {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("InvalidDocumentContent: parameter name is required")
		}
		switch p.Type {
		case ParamTypeString, ParamTypeStringList:
		default:
			return nil, fmt.Errorf("InvalidDocumentContent: parameter %s type must be String or StringList", name)
		}
		values, hasDefault, err := ssmParameterDefault(p.Default)
		if err != nil {
			return nil, fmt.Errorf("InvalidDocumentContent: parameter %s default must be a string or a list of strings", name)
		}
		if p.Type == ParamTypeString && hasDefault && len(values) != 1 {
			return nil, fmt.Errorf("InvalidDocumentContent: parameter %s default must be one string", name)
		}
		out[name] = ssmDocumentParameter{name: name, typ: p.Type, values: values, hasDefault: hasDefault}
	}
	return out, nil
}

func ssmParameterDefault(raw json.RawMessage) ([]string, bool, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, false, nil
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []string{one}, true, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, false, err
	}
	return list, true, nil
}

func referencedSSMDocumentParameters(commands []string) map[string]struct{} {
	refs := map[string]struct{}{}
	for _, cmd := range commands {
		for _, match := range ssmDocParamToken.FindAllStringSubmatch(cmd, -1) {
			if len(match) == 2 {
				refs[match[1]] = struct{}{}
			}
		}
	}
	return refs
}

func resolveSSMDocumentParameters(spec map[string]ssmDocumentParameter, provided map[string][]string, referenced map[string]struct{}) (map[string]ssmDocumentParameter, error) {
	if provided == nil {
		provided = map[string][]string{}
	}
	var unknown []string
	for name := range provided {
		if _, ok := spec[name]; !ok {
			unknown = append(unknown, name)
		}
	}
	sort.Strings(unknown)
	if len(unknown) > 0 {
		return nil, fmt.Errorf("ValidationException: unknown parameter %s", unknown[0])
	}
	out := make(map[string]ssmDocumentParameter, len(spec))
	var missing []string
	for name, param := range spec {
		values, ok := provided[name]
		if !ok {
			if !param.hasDefault {
				if _, used := referenced[name]; used {
					missing = append(missing, name)
				}
				continue
			}
			values = param.values
		}
		if param.typ == ParamTypeString && len(values) != 1 {
			return nil, fmt.Errorf("ValidationException: parameter %s must have one value", name)
		}
		copied := append([]string(nil), values...)
		out[name] = ssmDocumentParameter{name: name, typ: param.typ, values: copied, hasDefault: true}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		return nil, fmt.Errorf("ValidationException: parameter %s is required", missing[0])
	}
	return out, nil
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
