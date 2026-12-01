// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/cfgis/cfgms/pkg/logging"
)

const (
	apiKeysPath = "/api/v1/api-keys"

	apiKeyErrorBodyLimit = 64 << 10
)

var (
	apiKeyErrorCodePattern = regexp.MustCompile(`^[A-Z0-9_]{1,64}$`)

	errAPIKeyResponse = errors.New("failed to parse the controller's response")
)

var (
	apiKeyURL         string
	apiKeyTLSInsecure bool
	apiKeyServerName  string

	apiKeyName        string
	apiKeyPermissions []string
	apiKeyExpires     string
	apiKeyTenant      string
)

var apiKeyCmd = &cobra.Command{
	Use:   "api-key",
	Short: "Create, list, show and revoke API keys",
	Long: `Manage the API keys of the controller. An API key is a credential with a fixed
set of permissions for automation that calls the controller's REST API; cfg itself
never authenticates with one.`,
}

var apiKeyListCmd = &cobra.Command{
	Use:   "list",
	Short: "List API keys",
	Long: `List the API keys visible to the caller. Needs the api-key:list permission.
The key itself is never shown: the controller only returns it once, at creation.`,
	Args: cobra.NoArgs,
	RunE: runAPIKeyList,
}

var apiKeyGetCmd = &cobra.Command{
	Use:   "get <id>",
	Short: "Show one API key",
	Long: `Show the metadata of one API key. Needs the api-key:read permission.
The key itself is never shown: the controller only returns it once, at creation.`,
	Args: cobra.ExactArgs(1),
	RunE: runAPIKeyGet,
}

var apiKeyCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create an API key",
	Long: `Create an API key. Needs the api-key:create permission, a presence check and a
Strong credential: the admin bundle or --authenticator. A browser session opened
with 'cfg login' or 'cfg connect' can list and get API keys but cannot create or
revoke them.

The key is shown once and cannot be read again. It is written to stdout alone,
on one line, and the human text goes to stderr. With --output json stdout gets
the controller's response, including the key.

--expires takes a Go duration such as 720h or an RFC 3339 time; without it the
key has no expiry and lasts until it is revoked.

Examples:
  cfg api-key create --name example-report --permission steward:read --expires 720h`,
	Args: cobra.NoArgs,
	RunE: runAPIKeyCreate,
}

var apiKeyRevokeCmd = &cobra.Command{
	Use:   "revoke <id>",
	Short: "Revoke an API key",
	Long: `Revoke an API key; it stops working at once. Needs the api-key:delete permission
and a Strong credential: the admin bundle or --authenticator. A browser session
opened with 'cfg login' or 'cfg connect' cannot revoke API keys.

Examples:
  cfg api-key revoke key-1`,
	Args: cobra.ExactArgs(1),
	RunE: runAPIKeyRevoke,
}

func init() {
	pf := apiKeyCmd.PersistentFlags()
	pf.StringVar(&apiKeyURL, "url", "", "Controller API URL (env: CFGMS_API_URL)")
	pf.BoolVar(&apiKeyTLSInsecure, "tls-insecure", false, "Skip TLS verification (env: CFGMS_TLS_INSECURE)")
	pf.StringVar(&apiKeyServerName, "server-name", "", "Override TLS server name for certificate verification")

	cf := apiKeyCreateCmd.Flags()
	cf.StringVar(&apiKeyName, "name", "", "API key name (required)")
	cf.StringArrayVar(&apiKeyPermissions, "permission", nil, "Permission the key holds; repeat for more (at least one)")
	cf.StringVar(&apiKeyExpires, "expires", "", "Optional lifetime (Go duration, for example 720h) or end time (RFC 3339); without it the key has no expiry")
	cf.StringVar(&apiKeyTenant, "tenant", "", "Tenant the key belongs to (default: the caller's tenant)")
	_ = apiKeyCreateCmd.MarkFlagRequired("name")
	_ = apiKeyCreateCmd.MarkFlagRequired("permission")

	apiKeyCmd.AddCommand(apiKeyListCmd, apiKeyGetCmd, apiKeyCreateCmd, apiKeyRevokeCmd)
	rootCmd.AddCommand(apiKeyCmd)
}

// apiKeyRecord is the metadata of an API key. It has no key field, so nothing
// decoded into it can carry the secret even when the controller sends one.
type apiKeyRecord struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Permissions []string   `json:"permissions"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	TenantID    string     `json:"tenant_id"`
	RoleID      string     `json:"role_id,omitempty"`
}

type apiKeyCreated struct {
	apiKeyRecord
	Key string `json:"key"`
}

type apiKeyCreateBody struct {
	Name        string     `json:"name"`
	Permissions []string   `json:"permissions"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	TenantID    string     `json:"tenant_id,omitempty"`
}

func (k apiKeyRecord) expiry() string {
	if k.ExpiresAt == nil {
		return "never"
	}
	return k.ExpiresAt.UTC().Format(time.RFC3339)
}

func (k apiKeyRecord) created() string {
	return k.CreatedAt.UTC().Format(time.RFC3339)
}

func (k apiKeyRecord) permissions() string {
	return escapeControl(strings.Join(k.Permissions, ","))
}

func getAPIKeyClient() (*APIClient, error) {
	return commandGroupClient(apiKeyURL, apiKeyTLSInsecure, apiKeyServerName)
}

func apiKeyPath(id string) string {
	return apiKeysPath + "/" + url.PathEscape(id)
}

// apiKeyResponseError renders a non-success answer as its HTTP status and the error
// envelope's code only. The body is never shown: the controller may echo request
// data, including a key, into its message.
func apiKeyResponseError(resp *http.Response) error {
	code := apiErrorCodeFrom(io.LimitReader(resp.Body, apiKeyErrorBodyLimit))
	if apiKeyErrorCodePattern.MatchString(code) {
		return fmt.Errorf("the controller answered %d %s", resp.StatusCode, code)
	}
	return fmt.Errorf("the controller answered %d", resp.StatusCode)
}

// apiKeyExpiry resolves --expires: nil when it was not given, otherwise now plus a
// positive Go duration or an RFC 3339 time strictly after now, in UTC.
func apiKeyExpiry(value string, given bool, now time.Time) (*time.Time, error) {
	if !given {
		return nil, nil
	}
	if d, err := time.ParseDuration(value); err == nil {
		if d <= 0 {
			return nil, fmt.Errorf("--expires must be a positive duration")
		}
		t := now.Add(d).UTC()
		return &t, nil
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return nil, fmt.Errorf("invalid --expires %q: expected a Go duration such as 720h or an RFC 3339 time", logging.SanitizeLogValue(value))
	}
	if !t.After(now) {
		return nil, fmt.Errorf("--expires %s is not in the future", t.UTC().Format(time.RFC3339))
	}
	t = t.UTC()
	return &t, nil
}

// apiKeyFlagGiven treats a flag as given when it was set on the command line or its
// variable holds a value, so a flag given with an empty value is refused rather than
// silently selecting the behaviour of an absent flag.
func apiKeyFlagGiven(flags *pflag.FlagSet, name, value string) bool {
	return automationFlagChanged(flags, name) || value != ""
}

func validateAPIKeyPermissions(permissions []string) error {
	if len(permissions) == 0 {
		return errors.New("at least one --permission is required")
	}
	for _, p := range permissions {
		if strings.TrimSpace(p) == "" {
			return errors.New("--permission must not be empty")
		}
	}
	return nil
}

func apiKeyCreateRequest(flags *pflag.FlagSet, now time.Time) (apiKeyCreateBody, error) {
	if strings.TrimSpace(apiKeyName) == "" {
		return apiKeyCreateBody{}, errors.New("--name must not be empty")
	}
	if err := validateAPIKeyPermissions(apiKeyPermissions); err != nil {
		return apiKeyCreateBody{}, err
	}
	expiresAt, err := apiKeyExpiry(apiKeyExpires, apiKeyFlagGiven(flags, "expires", apiKeyExpires), now)
	if err != nil {
		return apiKeyCreateBody{}, err
	}
	if apiKeyFlagGiven(flags, "tenant", apiKeyTenant) && strings.TrimSpace(apiKeyTenant) == "" {
		return apiKeyCreateBody{}, errors.New("--tenant must not be empty")
	}
	return apiKeyCreateBody{Name: apiKeyName, Permissions: apiKeyPermissions, ExpiresAt: expiresAt, TenantID: apiKeyTenant}, nil
}

func printAPIKeyJSON(cmd *cobra.Command, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("failed to encode output: %w", err)
	}
	return printAutomationJSON(cmd, raw)
}

func createAPIKey(client *APIClient, body apiKeyCreateBody) (*apiKeyCreated, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("failed to encode request: %w", err)
	}
	resp, err := client.doRequest(context.Background(), http.MethodPost, apiKeysPath, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, apiKeyResponseError(resp)
	}
	var envelope struct {
		Data apiKeyCreated `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("the controller answered %d but its response could not be read; an API key may have been created, check with 'cfg api-key list'", resp.StatusCode)
	}
	if envelope.Data.Key == "" {
		return nil, fmt.Errorf("the controller returned no key for API key %s", logging.SanitizeLogValue(envelope.Data.ID))
	}
	return &envelope.Data, nil
}

func runAPIKeyCreate(cmd *cobra.Command, _ []string) error {
	body, err := apiKeyCreateRequest(cmd.Flags(), time.Now())
	if err != nil {
		return err
	}
	client, err := getAPIKeyClient()
	if err != nil {
		return err
	}
	created, err := createAPIKey(client, body)
	if err != nil {
		return fmt.Errorf("failed to create API key: %w", err)
	}
	return deliverAPIKeyToOutput(cmd, created)
}

func deliverAPIKeyToOutput(cmd *cobra.Command, created *apiKeyCreated) error {
	if automationJSON() {
		return printAPIKeyJSON(cmd, created)
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "API key %s (%s) created for tenant %s, expires %s.\nThe key below is shown once and cannot be read again; store it now.\n",
		escapeControl(created.ID), escapeControl(created.Name), escapeControl(created.TenantID), created.expiry())
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), created.Key)
	return nil
}

func fetchAPIKeyData(path string, out any) error {
	client, err := getAPIKeyClient()
	if err != nil {
		return err
	}
	data, err := envelopeCall(client, http.MethodGet, path, nil, apiKeyResponseError)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return errAPIKeyResponse
	}
	return nil
}

func apiKeyIDArg(arg string) (string, error) {
	if strings.TrimSpace(arg) == "" {
		return "", errors.New("the API key id must not be empty")
	}
	if arg == "." || arg == ".." {
		return "", errors.New("the API key id must not be '.' or '..'")
	}
	return arg, nil
}

func runAPIKeyList(cmd *cobra.Command, _ []string) error {
	keys := []apiKeyRecord{}
	if err := fetchAPIKeyData(apiKeysPath, &keys); err != nil {
		return fmt.Errorf("failed to list API keys: %w", err)
	}
	if keys == nil {
		keys = []apiKeyRecord{}
	}
	if automationJSON() {
		return printAPIKeyJSON(cmd, keys)
	}
	if len(keys) == 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No API keys found.")
		return nil
	}
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ID\tNAME\tTENANT\tPERMISSIONS\tCREATED\tEXPIRES")
	for _, k := range keys {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", escapeControl(k.ID), escapeControl(k.Name),
			escapeControl(k.TenantID), k.permissions(), k.created(), k.expiry())
	}
	return w.Flush()
}

func runAPIKeyGet(cmd *cobra.Command, args []string) error {
	id, err := apiKeyIDArg(args[0])
	if err != nil {
		return err
	}
	var key apiKeyRecord
	if err := fetchAPIKeyData(apiKeyPath(id), &key); err != nil {
		return fmt.Errorf("failed to get API key: %w", err)
	}
	if key.ID == "" {
		return fmt.Errorf("failed to get API key: %w", errAPIKeyResponse)
	}
	if automationJSON() {
		return printAPIKeyJSON(cmd, key)
	}
	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "ID: %s\nName: %s\nTenant: %s\nPermissions: %s\n",
		escapeControl(key.ID), escapeControl(key.Name), escapeControl(key.TenantID), key.permissions())
	if key.RoleID != "" {
		_, _ = fmt.Fprintf(out, "Role: %s\n", escapeControl(key.RoleID))
	}
	_, _ = fmt.Fprintf(out, "Created: %s\nExpires: %s\n", key.created(), key.expiry())
	return nil
}

func runAPIKeyRevoke(cmd *cobra.Command, args []string) error {
	id, err := apiKeyIDArg(args[0])
	if err != nil {
		return err
	}
	client, err := getAPIKeyClient()
	if err != nil {
		return err
	}
	if err := deleteAPIKey(client, id); err != nil {
		return fmt.Errorf("failed to revoke API key: %w", err)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "API key %s revoked.\n", escapeControl(id))
	return nil
}

// deleteAPIKey judges the revocation by status alone: a 200 or 204 means the key is
// revoked whatever the body holds.
func deleteAPIKey(client *APIClient, id string) error {
	resp, err := client.doRequest(context.Background(), http.MethodDelete, apiKeyPath(id), nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return apiKeyResponseError(resp)
}
