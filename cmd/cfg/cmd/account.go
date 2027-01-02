// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #3582: cfg account — account lifecycle and certificate-binding CLI verbs.
//
// All subcommands use resolveSessionOrBundleClient — account management is accessible
// via both session tokens and mTLS certificates. The underlying REST endpoints gate
// each verb via the appropriate permission (account:create, account:list, etc.) so the
// assurance requirement is enforced server-side, not at the CLI layer.
//
// The create/list/get/update/delete verbs mirror the existing cfg token and cfg tenant
// patterns. The bind-cert/certs/revoke-cert/rotate-cert verbs mirror cfg webauthn,
// including the --force guard on destructive actions.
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
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/softauthn"
)

var (
	accountAPIURL string

	// Lifecycle verb flags
	accountUsername         string
	accountTenantID         string
	accountRootScope        bool
	accountPermissions      []string
	accountDisabled         string // "true" or "false"; empty means not set
	accountResetCredentials bool
	accountJSONOutput       bool

	// Agent account enrollment by an approved key (cfg account create).
	accountEnrollmentRequest     string
	accountEnrollmentRequestFile string
	accountForce                 bool

	// Cert-binding verb flags
	accountCertSerial      string
	accountCertFingerprint string
	accountCertLabel       string
	accountCertNewSerial   string
)

// accountUsernameArgs is the Args of every account verb whose first argument is a
// <username>: exactly n arguments, the first one an account username. Cobra runs it
// before RunE, so a refused name reaches no prompt, credential lookup or request.
func accountUsernameArgs(n int) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := cobra.ExactArgs(n)(cmd, args); err != nil {
			return err
		}
		if err := checkAccountUsername("<username>", args[0]); err != nil {
			return fmt.Errorf("%w; nothing was sent", err)
		}
		return nil
	}
}

// accountCmd is the root command: cfg account ...
var accountCmd = &cobra.Command{
	Use:   "account",
	Short: "Manage web-admin accounts and their certificate credentials",
	Long: `Manage web-admin account lifecycle and bound mTLS certificate credentials.

Account subcommands call the /api/v1/accounts REST endpoints. Cert subcommands
call the /api/v1/accounts/{username}/certs endpoints.

Subcommands:
  create      Create or reset a web-admin account
  list        List all web-admin accounts
  get         Get a single web-admin account
  update      Update account permissions or disabled state
  delete      Delete an account (offboarding cascade)
  set-up      List the schedules and triggers an account set up
  revoke-set-up Revoke the schedules, triggers and workflow publications an account set up
  set-query-set Set or remove the own query set of an account
  show-query-set Show the own query set of an account
  deleted     List deleted accounts and revoke what a deleted person set up

  bind-cert   Bind an mTLS certificate serial to an account
  certs       List bound mTLS certificates for an account
  revoke-cert Revoke and unbind an mTLS certificate from an account
  rotate-cert Atomically swap old certificate for a new one
  revoke-enrollment-link Revoke an account's outstanding enrollment link
  revoke-enrollment-key  Revoke an account's approved, not yet registered authenticator key`,
}

// accountCreateCmd implements cfg account create.
var accountCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create or reset a web-admin account",
	Long: `Create a new web-admin account, or reset an existing one (upsert).

On creation a single-use enrollment magic link is printed. The link lets the
account's holder register their first passkey via the controller web UI.
The link is shown once and not stored in plaintext.

For an agent account whose software authenticator enrolls by an approved key,
pass the enrollment request the agent built with 'cfg authenticator request'
(--enrollment-request <text>, or --enrollment-request-file <path>, "-" for
standard input). No link is minted: the request's public key is approved for the
account, and the agent registers it with 'cfg authenticator enroll'. The request
names the account and its tenant (or root scope), so --username and --tenant-id
(or --root-scope) may be omitted; if given they must match, and a value that does
not is refused before anything is sent. The controller refuses to approve the
request for an account in any other tenant (ENROLLMENT_REQUEST_WRONG_TENANT). A
request made by an older cfg names no tenant and is refused
(ENROLLMENT_REQUEST_VERSION): the agent makes a new one. The key fingerprint and
the request's tenant are printed before anything is sent: compare the
fingerprint with the one the agent operator sees, over a channel other than the
one that carried the request.
--reset-credentials, allowed only with a request, re-approves a key for an
existing agent account: the request must come from a new authenticator (a request
for a credential the account holds is refused with
ENROLLMENT_REQUEST_CURRENT_CREDENTIAL). It removes the account's passkeys and clears its
software-authenticator flag, so a root-scope operator sets the flag again with
'cfg account software-authenticator <username> --enabled=true' before the agent
runs 'cfg authenticator enroll'.

When the administrator and the agent are on the same host, --enroll-authenticator
<name> does the whole enrollment in this one process: it builds the request from
the local authenticator <name> (made with 'cfg authenticator create'), creates the
account with its key approved, sets the account's software-authenticator flag and
registers the authenticator. It needs --username and --tenant-id (or --root-scope,
for a TPM-held authenticator only), and cannot be combined with an enrollment
request or --reset-credentials. It only creates a new account: an account that
already exists is refused. Nothing secret is printed, written or passed to another
process. Before anything is created it asks the controller whether the account
could hold a software authenticator and whether this session may set the flag (a
root-scope administrator holding account:set-software-authenticator), checks the
account does not exist, and checks a TPM-held key can offer its proof; if not, it
creates nothing and names the missing step. The account create and the flag each
take their own presence tap. If a later step fails, the account and its approval
stay, and the message names the command that finishes the enrollment. The agent's
authenticator and this cfg credential share one OS user profile, the agent's: on
success the command reminds you to run 'cfg disconnect' and remove any admin bundle
that user can read before the agent runs.

Examples:
  cfg account create --username alice
  cfg account create --username alice --tenant-id acme-corp
  cfg account create --username alice --root-scope
  cfg account create --username alice --permission account:list --permission account:get
  cfg account create --enrollment-request-file ./agent-1.request
  cfg account create --username agent-1-acme --enrollment-request "$REQUEST" --reset-credentials
  cfg account create --username agent-1-acme --tenant-id acme-corp --enroll-authenticator agent-1`,
	RunE: runAccountCreate,
}

// accountListCmd implements cfg account list.
var accountListCmd = &cobra.Command{
	Use:   "list",
	Short: "List web-admin accounts",
	Long: `List all web-admin accounts visible to the caller's tenant scope.

Examples:
  cfg account list
  cfg account list --json`,
	RunE: runAccountList,
}

// accountGetCmd implements cfg account get.
var accountGetCmd = &cobra.Command{
	Use:   "get <username>",
	Short: "Get a web-admin account",
	Long: `Get account identity and status for a single web-admin account.
Returns tenant_id, root_scope, permissions, disabled state, and whether
an outstanding enrollment link exists.

Examples:
  cfg account get alice
  cfg account get alice --json`,
	Args: accountUsernameArgs(1),
	RunE: runAccountGet,
}

// accountUpdateCmd implements cfg account update.
var accountUpdateCmd = &cobra.Command{
	Use:   "update <username>",
	Short: "Update a web-admin account",
	Long: `Update account permissions and/or disabled state, or reset a person account's
credentials.

All fields are optional — omitted flags retain existing values.

Without --revoke-set-up the schedules and triggers the person set up keep running under
them, and the workflow versions they published keep verifying, whatever the change.
--revoke-set-up is accepted only with --disabled=true or --permission (a change that can
remove access); any other update refuses it before sending anything. With it they are
revoked once the change is written: each trigger stops, cannot be enabled again and runs only
after a person claims it, and each published version stops verifying until a person who may
publish publishes it again. The exit status is non-zero
when the revocation is incomplete or the controller does not confirm it; retry it with
'cfg account revoke-set-up <username>'. See what is covered with 'cfg account set-up <username>'.

--reset-credentials removes the account's passkeys, ends its web sessions and
issues a new enrollment link. It is for a person account, and is refused with
PERMISSION_ESCALATION when the account holds a permission you do not hold (a
root-scope account needs a root-scope administrator). An agent account (one
that enrolls its software authenticator by an enrollment request) is refused with
ENROLLMENT_REQUEST_REQUIRED; it is re-keyed with a new enrollment request instead:
'cfg authenticator request' on the agent host, then
'cfg account create --username <username> --enrollment-request-file <file> --reset-credentials',
then 'cfg account software-authenticator <username> --enabled=true' (the reset
clears the flag), then 'cfg authenticator enroll' on the agent host.

Examples:
  cfg account update alice --permission account:list --permission account:get
  cfg account update alice --disabled=true
  cfg account update alice --disabled=false
  cfg account update alice --reset-credentials
  cfg account update alice --disabled=true --revoke-set-up`,
	Args: accountUsernameArgs(1),
	RunE: runAccountUpdate,
}

// accountDeleteCmd implements cfg account delete.
var accountDeleteCmd = &cobra.Command{
	Use:   "delete <username>",
	Short: "Delete a web-admin account",
	Long: `Delete a web-admin account via the offboarding cascade:
disable → revoke bound certificates → revoke sessions → delete.

This is irreversible. Use --force to skip the interactive confirmation prompt.

Without --revoke-set-up the schedules and triggers the person set up keep running, and the
workflow versions they published keep verifying. Only a trigger outside the root tenant whose
owner was root-bound (root-scope or in the root tenant), or was deleted with no deleted-account
record, is refused (owner_deleted) fire after fire and stopped once it has been refused for at
least five minutes. With --revoke-set-up every workflow version the person published is
revoked before the account is removed (when that cannot be stored the delete fails and the
account stays, disabled: run the delete again), and the triggers are revoked once the account
is deleted: each stops, cannot be enabled again and runs only after a person claims it. The
exit status is non-zero when the revocation is incomplete or the controller does not confirm
it; retry it with 'cfg account deleted revoke-set-up <id>' (the account ID is in 'cfg account
deleted list'). That verb also revokes, at any later time, what a person deleted without
--revoke-set-up set up. See what is covered with 'cfg account set-up <username>' first.

Examples:
  cfg account delete alice
  cfg account delete alice --force
  cfg account delete alice --revoke-set-up --force`,
	Args: accountUsernameArgs(1),
	RunE: runAccountDelete,
}

// accountBindCertCmd implements cfg account bind-cert.
var accountBindCertCmd = &cobra.Command{
	Use:   "bind-cert <username>",
	Short: "Bind an mTLS certificate to an account",
	Long: `Bind a certificate serial to a web-admin account.

The serial must be a 1-40 character alphanumeric string (matching CFGMS-issued
and common external CA serial formats). A serial can be bound to at most one
account at a time.

Examples:
  cfg account bind-cert alice --serial 12345
  cfg account bind-cert alice --serial 12345 --label "primary laptop"`,
	Args: accountUsernameArgs(1),
	RunE: runAccountBindCert,
}

// accountCertsCmd implements cfg account certs.
var accountCertsCmd = &cobra.Command{
	Use:   "certs <username>",
	Short: "List bound mTLS certificates for an account",
	Long: `List all mTLS certificate bindings for a web-admin account.

Examples:
  cfg account certs alice
  cfg account certs alice --json`,
	Args: accountUsernameArgs(1),
	RunE: runAccountCerts,
}

// accountRevokeCertCmd implements cfg account revoke-cert.
var accountRevokeCertCmd = &cobra.Command{
	Use:   "revoke-cert <username> <serial>",
	Short: "Revoke and unbind an mTLS certificate from an account",
	Long: `Revoke an mTLS certificate via the controller CA, then remove the binding.

This is irreversible — the certificate is added to the CRL and will be rejected
on all subsequent admin mTLS connections. Use --force to skip the interactive
confirmation prompt.

Examples:
  cfg account revoke-cert alice 12345
  cfg account revoke-cert alice 12345 --force`,
	Args: accountUsernameArgs(2),
	RunE: runAccountRevokeCert,
}

// accountRotateCertCmd implements cfg account rotate-cert.
var accountRotateCertCmd = &cobra.Command{
	Use:   "rotate-cert <username> <old_serial>",
	Short: "Atomically rotate an mTLS certificate binding",
	Long: `Bind a new certificate serial and revoke the old one in a single resumable operation.

The operation is safe to retry: if interrupted between binding the new serial
and revoking the old one, a repeated call with the same arguments completes
the rotation without a second bind or a second revocation attempt.

Examples:
  cfg account rotate-cert alice 12345 --new-serial 67890
  cfg account rotate-cert alice 12345 --new-serial 67890 --force`,
	Args: accountUsernameArgs(2),
	RunE: runAccountRotateCert,
}

func init() {
	accountCmd.PersistentFlags().StringVar(&accountAPIURL, "url", "", "Controller REST API URL (env: CFGMS_API_URL)")

	// create flags
	accountCreateCmd.Flags().StringVar(&accountUsername, "username", "", "Account username (required unless an enrollment request names it)")
	accountCreateCmd.Flags().StringVar(&accountTenantID, "tenant-id", "", "Tenant ID for the new account (taken from an enrollment request when omitted)")
	accountCreateCmd.Flags().BoolVar(&accountRootScope, "root-scope", false, "Grant cross-tenant root scope (mutually exclusive with --tenant-id; taken from an enrollment request when omitted)")
	accountCreateCmd.Flags().StringArrayVar(&accountPermissions, "permission", nil, "Permission to grant (repeatable)")
	accountCreateCmd.Flags().BoolVar(&accountJSONOutput, "json", false, "Emit JSON output")
	accountCreateCmd.Flags().StringVar(&accountEnrollmentRequest, "enrollment-request", "", "Enrollment request text from 'cfg authenticator request' (approves its key; mints no link)")
	accountCreateCmd.Flags().StringVar(&accountEnrollmentRequestFile, "enrollment-request-file", "", "File holding the enrollment request ('-' reads standard input)")
	accountCreateCmd.Flags().BoolVar(&accountResetCredentials, "reset-credentials", false, "Re-approve a key for an existing agent account (only with an enrollment request)")
	accountCreateCmd.Flags().StringVar(&accountEnrollAuthenticator, "enroll-authenticator", "", "Name of a local software authenticator: create the account with its key approved, set the software-authenticator flag and register it, in one run")

	// list flags
	accountListCmd.Flags().BoolVar(&accountJSONOutput, "json", false, "Emit JSON output")

	// get flags
	accountGetCmd.Flags().BoolVar(&accountJSONOutput, "json", false, "Emit JSON output")

	// update flags
	accountUpdateCmd.Flags().StringArrayVar(&accountPermissions, "permission", nil, "Permission to set (repeatable; replaces existing set)")
	accountUpdateCmd.Flags().StringVar(&accountDisabled, "disabled", "", "Set disabled state: true or false")
	accountUpdateCmd.Flags().BoolVar(&accountResetCredentials, "reset-credentials", false, "For a person account: revoke existing passkeys and issue a new enrollment link. It is "+
		"refused for an agent account (ENROLLMENT_REQUEST_REQUIRED); re-key that with 'cfg account create --enrollment-request-file <file> --reset-credentials'")
	accountUpdateCmd.Flags().BoolVar(&accountJSONOutput, "json", false, "Emit JSON output")

	// delete flags
	accountDeleteCmd.Flags().BoolVar(&accountForce, "force", false, "Skip confirmation prompt")

	// bind-cert flags
	accountBindCertCmd.Flags().StringVar(&accountCertSerial, "serial", "", "Certificate serial number (required)")
	accountBindCertCmd.Flags().StringVar(&accountCertFingerprint, "fingerprint", "", "Certificate fingerprint (optional; stored for audit correlation)")
	accountBindCertCmd.Flags().StringVar(&accountCertLabel, "label", "", "Human-readable label for the binding")
	_ = accountBindCertCmd.MarkFlagRequired("serial")

	// certs flags
	accountCertsCmd.Flags().BoolVar(&accountJSONOutput, "json", false, "Emit JSON output")

	// revoke-cert flags
	accountRevokeCertCmd.Flags().BoolVar(&accountForce, "force", false, "Skip confirmation prompt")

	// rotate-cert flags
	accountRotateCertCmd.Flags().StringVar(&accountCertNewSerial, "new-serial", "", "New certificate serial number (required)")
	accountRotateCertCmd.Flags().StringVar(&accountCertFingerprint, "fingerprint", "", "New certificate fingerprint (optional; stored for audit correlation)")
	accountRotateCertCmd.Flags().BoolVar(&accountForce, "force", false, "Skip confirmation prompt")
	_ = accountRotateCertCmd.MarkFlagRequired("new-serial")

	accountCmd.AddCommand(accountCreateCmd)
	accountCmd.AddCommand(accountListCmd)
	accountCmd.AddCommand(accountGetCmd)
	accountCmd.AddCommand(accountUpdateCmd)
	accountCmd.AddCommand(accountDeleteCmd)
	accountCmd.AddCommand(accountBindCertCmd)
	accountCmd.AddCommand(accountCertsCmd)
	accountCmd.AddCommand(accountRevokeCertCmd)
	accountCmd.AddCommand(accountRotateCertCmd)
	accountCmd.AddCommand(accountRevokeEnrollmentLinkCmd)
	accountCmd.AddCommand(accountRevokeEnrollmentKeyCmd)
}

// getAccountClient returns an APIClient for account commands.
func getAccountClient() (*APIClient, error) {
	apiURL := accountAPIURL
	if apiURL == "" {
		apiURL = os.Getenv("CFGMS_API_URL")
	}
	client, err := resolveSessionOrBundleClient(apiURL, false, "")
	if err != nil {
		return nil, fmt.Errorf("failed to resolve API client: %w", err)
	}
	if client == nil {
		return nil, fmt.Errorf("no controller connection found — run 'cfg connect' or set CFGMS_API_URL")
	}
	return client, nil
}

// confirmDestructive prompts the user for confirmation unless --force is set.
// Returns nil when the action should proceed, or an error to abort.
//
// The answer is read from cmd.InOrStdin(), which resolves to os.Stdin for the real
// command tree and to a caller-supplied reader when a test drives the command — so
// the prompt path itself is exercisable rather than short-circuited.
func confirmDestructive(cmd *cobra.Command, prompt string, force bool) error {
	if force {
		return nil
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s [y/N]: ", prompt)
	var response string
	_, _ = fmt.Fscan(cmd.InOrStdin(), &response)
	if strings.ToLower(strings.TrimSpace(response)) != "y" {
		return fmt.Errorf("aborted")
	}
	return nil
}

// --- request/response types mirroring the server-side structs ---

// apiAccountCreateRequest mirrors api.AccountRequest.
type apiAccountCreateRequest struct {
	Username    string   `json:"username"`
	TenantID    string   `json:"tenant_id,omitempty"`
	RootScope   bool     `json:"root_scope,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	// EnrollmentRequest is the text form of an agent's enrollment request. When set,
	// the controller approves its key and mints no enrollment link.
	EnrollmentRequest string `json:"enrollment_request,omitempty"`
	// ResetCredentials re-approves an existing agent account; sent only with a request.
	ResetCredentials bool `json:"reset_credentials,omitempty"`
}

// apiAccountUpdateRequest mirrors api.AccountUpdateRequest.
type apiAccountUpdateRequest struct {
	Permissions *[]string `json:"permissions"`
	Disabled    *bool     `json:"disabled"`
	// ResetCredentials is omitted unless set so plain updates never reset passkeys.
	ResetCredentials bool `json:"reset_credentials,omitempty"`
	// RevokeSetUp asks to revoke the schedules and triggers the account set up; sent only
	// when set, so a plain update leaves them running.
	RevokeSetUp bool `json:"revoke_set_up,omitempty"`
}

// apiAccountInfo mirrors api.AccountInfo.
type apiAccountInfo struct {
	ID                           string   `json:"id"`
	Username                     string   `json:"username"`
	TenantID                     string   `json:"tenant_id"`
	RootScope                    bool     `json:"root_scope"`
	Permissions                  []string `json:"permissions"`
	Disabled                     bool     `json:"disabled"`
	CreatedAt                    string   `json:"created_at"`
	HasOutstandingEnrollmentLink bool     `json:"has_outstanding_enrollment_link"`
	// EnrollmentKey is the approved, not yet registered authenticator key, when one is
	// pending. Public material only.
	EnrollmentKey *apiEnrollmentKeyInfo `json:"enrollment_key,omitempty"`
}

// apiEnrollmentKeyInfo mirrors api.EnrollmentKeyInfo.
type apiEnrollmentKeyInfo struct {
	Fingerprint  string `json:"fingerprint"`
	CredentialID string `json:"credential_id"`
	ApprovedAt   string `json:"approved_at"`
	ExpiresAt    string `json:"expires_at"`
}

// enrollmentKeyLine is the one-line account state for an approved key.
func enrollmentKeyLine(k *apiEnrollmentKeyInfo) string {
	line := "key approved, fingerprint " + logging.SanitizeLogValue(k.Fingerprint)
	if k.ExpiresAt != "" {
		line += " (expires " + logging.SanitizeLogValue(k.ExpiresAt) + ")"
	}
	return line
}

// apiAccountCreateResponse mirrors api.AccountCreateResponse.
type apiAccountCreateResponse struct {
	apiAccountInfo
	EnrollmentMagicLink string `json:"enrollment_magic_link,omitempty"`
	apiSetUpRevocation
}

// apiCertBindingInfo mirrors api.CertBindingInfo.
// LastUsedAt is empty when the server omits last_used_at — a binding that has never
// authenticated (Issue #3715). Display code must render that as an explicit "never"
// value, not a blank line.
type apiCertBindingInfo struct {
	Serial      string `json:"serial"`
	Fingerprint string `json:"fingerprint"`
	Label       string `json:"label,omitempty"`
	BoundAt     string `json:"bound_at"`
	LastUsedAt  string `json:"last_used_at,omitempty"`
}

// certBindingLastUsedDisplay renders a binding's LastUsedAt for human-readable output,
// making the never-used state explicit rather than printing a blank value.
func certBindingLastUsedDisplay(lastUsedAt string) string {
	if lastUsedAt == "" {
		return "never"
	}
	return lastUsedAt
}

// apiBindCertRequest mirrors api.BindCertRequest.
type apiBindCertRequest struct {
	Serial      string `json:"serial"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Label       string `json:"label,omitempty"`
}

// apiRotateCertRequest mirrors api.RotateCertRequest.
type apiRotateCertRequest struct {
	Serial      string `json:"serial"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// --- API client methods ---

// AccountCreate calls POST /api/v1/accounts.
func (c *APIClient) AccountCreate(ctx context.Context, req *apiAccountCreateRequest) (*apiAccountCreateResponse, error) {
	result, _, err := c.AccountCreateStatus(ctx, req)
	return result, err
}

// AccountCreateStatus is AccountCreate that also returns the HTTP status the controller
// answered with: 201 for a new account, 200 for an existing one it updated (the route
// is an upsert), the error status of a refusal, or 0 when no answer arrived.
func (c *APIClient) AccountCreateStatus(ctx context.Context, req *apiAccountCreateRequest) (*apiAccountCreateResponse, int, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", "/api/v1/accounts", bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusConflict {
			if err := enrollmentRequestRefusal(peekAPIErrorCode(resp)); err != nil {
				return nil, resp.StatusCode, err
			}
		}
		return nil, resp.StatusCode, c.parseError(resp)
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("failed to decode response: %w", err)
	}
	var result apiAccountCreateResponse
	if err := json.Unmarshal(envelope.Data, &result); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("failed to decode account data: %w", err)
	}
	return &result, resp.StatusCode, nil
}

// The controller's codes for an enrollment request it refuses because of its tenant
// binding (features/controller/api/enroll_key.go): 400 for the first two, 409 for a
// write that would also move the account.
const (
	codeEnrollmentRequestWrongTenant = "ENROLLMENT_REQUEST_WRONG_TENANT"
	codeEnrollmentRequestVersion     = "ENROLLMENT_REQUEST_VERSION"
	codeEnrollmentRequestScopeChange = "ENROLLMENT_REQUEST_SCOPE_CHANGE"
)

// enrollmentRequestRefusal explains the controller's refusal of an enrollment request
// for its tenant binding, or returns nil for any other code. Nothing was written.
func enrollmentRequestRefusal(code string) error {
	switch code {
	case codeEnrollmentRequestWrongTenant:
		return fmt.Errorf("the controller refused the enrollment request (%s): it was made for an account in a "+
			"different tenant (or scope) than this account's, and the controller approves it only for an account in "+
			"the tenant it names; nothing was changed", code)
	case codeEnrollmentRequestVersion:
		return fmt.Errorf("the controller refused the enrollment request (%s): it was made by an older cfg and names no "+
			"tenant; on the agent host make a new request with a current cfg ('cfg authenticator request <name> "+
			"--account <username> --tenant-id <tenant>'); nothing was changed", code)
	case codeEnrollmentRequestScopeChange:
		return fmt.Errorf("the controller refused the enrollment request (%s): this command would also move the "+
			"account to another tenant or scope, and a key is never approved in the write that moves the account; "+
			"leave out --tenant-id and --root-scope to keep the account where it is, or move the account first; "+
			"nothing was changed", code)
	}
	return nil
}

// errAccountNotFound is the error AccountGet wraps when the controller answers 404.
var errAccountNotFound = errors.New("account not found")

// AccountList calls GET /api/v1/accounts.
func (c *APIClient) AccountList(ctx context.Context) ([]apiAccountInfo, error) {
	resp, err := c.doRequest(ctx, "GET", "/api/v1/accounts", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	var accounts []apiAccountInfo
	if err := json.Unmarshal(envelope.Data, &accounts); err != nil {
		return nil, fmt.Errorf("failed to decode account list: %w", err)
	}
	return accounts, nil
}

// AccountGet calls GET /api/v1/accounts/{username}.
func (c *APIClient) AccountGet(ctx context.Context, username string) (*apiAccountInfo, error) {
	resp, err := c.doRequest(ctx, "GET", accountPath(username, ""), nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w: %s", errAccountNotFound, username)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	var account apiAccountInfo
	if err := json.Unmarshal(envelope.Data, &account); err != nil {
		return nil, fmt.Errorf("failed to decode account data: %w", err)
	}
	return &account, nil
}

// AccountUpdate calls PUT /api/v1/accounts/{username}.
func (c *APIClient) AccountUpdate(ctx context.Context, username string, req *apiAccountUpdateRequest) (*apiAccountCreateResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "PUT", accountPath(username, ""), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("account not found: %s", username)
	}
	if resp.StatusCode == http.StatusConflict && peekAPIErrorCode(resp) == codeEnrollmentRequestRequired {
		return nil, enrollmentRequestRequiredError(username)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	var result apiAccountCreateResponse
	if err := json.Unmarshal(envelope.Data, &result); err != nil {
		return nil, fmt.Errorf("failed to decode account data: %w", err)
	}
	return &result, nil
}

// AccountDelete calls DELETE /api/v1/accounts/{username}, with ?revoke_set_up=true when
// revokeSetUp is set, and returns what the controller revoked.
func (c *APIClient) AccountDelete(ctx context.Context, username string, revokeSetUp bool) (apiSetUpRevocation, error) {
	path := accountPath(username, "")
	if revokeSetUp {
		path += "?revoke_set_up=true"
	}
	resp, err := c.doRequest(ctx, "DELETE", path, nil)
	if err != nil {
		return apiSetUpRevocation{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return apiSetUpRevocation{}, fmt.Errorf("account not found: %s", username)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return apiSetUpRevocation{}, c.parseError(resp)
	}
	if resp.StatusCode == http.StatusNoContent {
		return apiSetUpRevocation{}, nil
	}
	return decodeSetUpRevocation(resp.Body), nil
}

// AccountBindCert calls POST /api/v1/accounts/{username}/certs/bind.
func (c *APIClient) AccountBindCert(ctx context.Context, username string, req *apiBindCertRequest) (*apiCertBindingInfo, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", accountPath(username, "/certs/bind"), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	var result apiCertBindingInfo
	if err := json.Unmarshal(envelope.Data, &result); err != nil {
		return nil, fmt.Errorf("failed to decode binding data: %w", err)
	}
	return &result, nil
}

// AccountListCerts calls GET /api/v1/accounts/{username}/certs.
func (c *APIClient) AccountListCerts(ctx context.Context, username string) ([]apiCertBindingInfo, error) {
	resp, err := c.doRequest(ctx, "GET", accountPath(username, "/certs"), nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("account not found: %s", username)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	var bindings []apiCertBindingInfo
	if err := json.Unmarshal(envelope.Data, &bindings); err != nil {
		return nil, fmt.Errorf("failed to decode cert bindings: %w", err)
	}
	return bindings, nil
}

// AccountRevokeCert calls POST /api/v1/accounts/{username}/certs/revoke/{serial}.
func (c *APIClient) AccountRevokeCert(ctx context.Context, username, serial string) error {
	path := accountPath(username, "/certs/revoke/"+url.PathEscape(serial))
	resp, err := c.doRequest(ctx, "POST", path, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("account or certificate binding not found")
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return c.parseError(resp)
	}
	return nil
}

// codeEnrollmentRequestRequired is the controller's refusal of a credential reset that
// carries no enrollment request on an account that enrolls by one: an account whose
// software-authenticator flag is set, that has an approved key pending, or that holds
// a CFGMS software-authenticator credential. Such an account never gets an enrollment
// link.
const codeEnrollmentRequestRequired = "ENROLLMENT_REQUEST_REQUIRED"

// enrollmentRequestRequiredError explains the refusal and names the re-key steps in
// the order they must run. The flag step comes after the reset because the reset
// clears the flag, and before the enroll because the enroll is refused without it.
func enrollmentRequestRequiredError(username string) error {
	u := logging.SanitizeLogValue(username)
	return fmt.Errorf("account %q enrolls its software authenticator by an enrollment request, so its credentials "+
		"are not reset with an enrollment link (%s). Re-key it instead:\n"+
		"  1. On the agent host, make a new authenticator and its request:\n"+
		"       cfg authenticator create <new-name> --url <controller-url> --ca-cert <controller-ca.pem>\n"+
		"       cfg authenticator request <new-name> --account %s --tenant-id <its tenant> --output <file>\n"+
		"       (--root-scope instead of --tenant-id for a root agent account)\n"+
		"  2. Approve the request, which removes the account's passkeys (presence tap):\n"+
		"       cfg account create --username %s --enrollment-request-file <file> --reset-credentials\n"+
		"  3. A root-scope operator sets the software-authenticator flag again; the reset clears it (presence tap):\n"+
		"       cfg account software-authenticator %s --enabled=true\n"+
		"  4. On the agent host, register the new authenticator:\n"+
		"       cfg authenticator enroll <new-name>",
		u, codeEnrollmentRequestRequired, u, u, u)
}

// AccountRevokeEnrollmentLink calls POST /api/v1/accounts/{username}/enrollment-link/revoke.
// The refusals are told apart by the error envelope's code, not by status alone: a 404
// from the router for an unknown path carries no ACCOUNT_NOT_FOUND code.
func (c *APIClient) AccountRevokeEnrollmentLink(ctx context.Context, username string) error {
	path := accountPath(username, "/enrollment-link/revoke")
	resp, err := c.doRequest(ctx, "POST", path, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusOK {
		return nil
	}
	switch code := peekAPIErrorCode(resp); {
	case resp.StatusCode == http.StatusNotFound && code == "ACCOUNT_NOT_FOUND":
		return fmt.Errorf("account %q not found", username)
	case resp.StatusCode == http.StatusConflict && code == "NO_OUTSTANDING_LINK":
		return fmt.Errorf("account %q has no outstanding enrollment link", username)
	case resp.StatusCode == http.StatusConflict && code == "ACCOUNT_MODIFIED":
		return fmt.Errorf("account %q was modified concurrently; run the command again", username)
	}
	return c.parseError(resp)
}

// AccountRevokeEnrollmentKey calls POST /api/v1/accounts/{username}/enrollment-key/revoke.
// As for the link route, the refusals are told apart by the error envelope's code.
func (c *APIClient) AccountRevokeEnrollmentKey(ctx context.Context, username string) error {
	path := accountPath(username, "/enrollment-key/revoke")
	resp, err := c.doRequest(ctx, "POST", path, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusOK {
		return nil
	}
	switch code := peekAPIErrorCode(resp); {
	case resp.StatusCode == http.StatusNotFound && code == "ACCOUNT_NOT_FOUND":
		return fmt.Errorf("account %q not found", username)
	case resp.StatusCode == http.StatusConflict && code == "NO_PENDING_ENROLLMENT_KEY":
		return fmt.Errorf("account %q has no pending approved enrollment key", username)
	case resp.StatusCode == http.StatusConflict && code == "ACCOUNT_MODIFIED":
		return fmt.Errorf("account %q was modified concurrently; run the command again", username)
	}
	return c.parseError(resp)
}

// AccountRotateCert calls POST /api/v1/accounts/{username}/certs/rotate/{old_serial}.
func (c *APIClient) AccountRotateCert(ctx context.Context, username, oldSerial string, req *apiRotateCertRequest) error {
	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	path := accountPath(username, "/certs/rotate/"+url.PathEscape(oldSerial))
	resp, err := c.doRequest(ctx, "POST", path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("account or old certificate binding not found")
	}
	if resp.StatusCode != http.StatusOK {
		return c.parseError(resp)
	}
	return nil
}

// --- command handlers ---

func runAccountCreate(cmd *cobra.Command, args []string) error {
	if accountEnrollAuthenticator != "" || cmd.Flags().Changed("enroll-authenticator") {
		return runAccountCreateEnrollAuthenticator(cmd)
	}
	req, enroll, err := buildAccountCreateRequest(cmd)
	if err != nil {
		return err
	}
	client, err := getAccountClient()
	if err != nil {
		return err
	}
	announceEnrollmentRequest(cmd, enroll, req.Username)

	result, err := client.AccountCreate(context.Background(), req)
	if err != nil {
		return fmt.Errorf("failed to create account: %w", err)
	}
	if enroll != nil {
		return printApprovedAccount(cmd, enroll.parsed, result, req.ResetCredentials)
	}
	if accountJSONOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Account provisioned: %s\n", result.Username)
	printAccountInfo(cmd, &result.apiAccountInfo)
	if result.EnrollmentMagicLink != "" {
		printEnrollmentLink(cmd, client.BaseURL(), result.EnrollmentMagicLink)
	} else {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(),
			"\n  No enrollment link issued (account already exists). To issue a new one run:\n    cfg account update %s --reset-credentials\n"+
				"  (a person account; an agent account is re-keyed with an enrollment request and\n"+
				"  'cfg account create --enrollment-request-file <file> --reset-credentials')\n",
			result.Username)
	}
	return nil
}

// buildAccountCreateRequest checks the create flags and returns the request body, and
// the parsed enrollment request when one was given. Every refusal happens here, before
// any controller is contacted.
func buildAccountCreateRequest(cmd *cobra.Command) (*apiAccountCreateRequest, *accountEnrollment, error) {
	enroll, err := readAccountEnrollmentRequest(cmd)
	if err != nil {
		return nil, nil, err
	}
	username, err := resolveAccountCreateUsername(enroll)
	if err != nil {
		return nil, nil, err
	}
	if accountResetCredentials && enroll == nil {
		return nil, nil, fmt.Errorf("--reset-credentials on create needs an enrollment request (--enrollment-request or " +
			"--enrollment-request-file); to reset a person account use 'cfg account update --reset-credentials'")
	}
	if accountRootScope && accountTenantID != "" {
		return nil, nil, fmt.Errorf("--root-scope and --tenant-id are mutually exclusive")
	}
	tenantID, rootScope, err := resolveAccountCreateScope(enroll)
	if err != nil {
		return nil, nil, err
	}
	req := &apiAccountCreateRequest{
		Username:    username,
		TenantID:    tenantID,
		RootScope:   rootScope,
		Permissions: accountPermissions,
	}
	if enroll != nil {
		req.EnrollmentRequest = enroll.text
		req.ResetCredentials = accountResetCredentials
	}
	return req, enroll, nil
}

// resolveAccountCreateUsername returns the account to create: --username, or the account
// the enrollment request names. A --username that differs from the request's account is
// refused, so a request made for one account is never approved for another.
func resolveAccountCreateUsername(enroll *accountEnrollment) (string, error) {
	username := accountUsername
	if enroll != nil {
		if username == "" {
			return enroll.parsed.Account, nil
		}
		if username != enroll.parsed.Account {
			return "", fmt.Errorf("--username %q is not the account the enrollment request was made for (%q); nothing was sent",
				logging.SanitizeLogValue(username), logging.SanitizeLogValue(enroll.parsed.Account))
		}
	}
	if username == "" {
		return "", fmt.Errorf("--username is required (an enrollment request names its account, so it may be omitted with one)")
	}
	return username, nil
}

// resolveAccountCreateScope returns the scope of the account to create: --tenant-id or
// --root-scope, or the tenant (or root scope) the enrollment request names. A flag that
// differs from the request's is refused, so a request made for one tenant is never sent
// for another; the controller refuses such a request too (ENROLLMENT_REQUEST_WRONG_TENANT).
func resolveAccountCreateScope(enroll *accountEnrollment) (tenantID string, rootScope bool, err error) {
	if enroll == nil {
		return accountTenantID, accountRootScope, nil
	}
	want := enroll.parsed.Scope()
	switch {
	case !accountRootScope && accountTenantID == "":
		return want.TenantID, want.RootScope, nil
	case accountRootScope && !want.RootScope:
		return "", false, fmt.Errorf("--root-scope was given, but the enrollment request was made for an account in "+
			"tenant %q; nothing was sent", logging.SanitizeLogValue(want.TenantID))
	case accountTenantID != "" && want.RootScope:
		return "", false, fmt.Errorf("--tenant-id %q was given, but the enrollment request was made for a root-scope "+
			"account; nothing was sent", logging.SanitizeLogValue(accountTenantID))
	case accountTenantID != "" && accountTenantID != want.TenantID:
		return "", false, fmt.Errorf("--tenant-id %q is not the tenant the enrollment request was made for (%q); "+
			"nothing was sent", logging.SanitizeLogValue(accountTenantID), logging.SanitizeLogValue(want.TenantID))
	}
	return accountTenantID, accountRootScope, nil
}

// announceEnrollmentRequest shows the fingerprint of the key about to be approved and
// the tenant the request names. It runs before the request is sent, so the fingerprint
// can be compared with the agent operator's before the administrator's presence tap
// approves the key. It is on stderr in --json mode so stdout stays one JSON document.
// It does nothing without a request.
func announceEnrollmentRequest(cmd *cobra.Command, enroll *accountEnrollment, username string) {
	if enroll == nil {
		return
	}
	notice := cmd.OutOrStdout()
	if accountJSONOutput {
		notice = cmd.ErrOrStderr()
	}
	_, _ = fmt.Fprintf(notice, "Enrollment request for account %s in %s, key fingerprint: %s\n"+
		"Compare it with the fingerprint the agent operator sees before approving.\n",
		logging.SanitizeLogValue(username), logging.SanitizeLogValue(enrollScopeWhere(enroll.parsed.Scope())),
		enroll.parsed.Fingerprint)
}

// accountEnrollment is a parsed enrollment request and the text that was parsed.
type accountEnrollment struct {
	text   string
	parsed *softauthn.EnrollmentRequest
}

// readAccountEnrollmentRequest reads and verifies the enrollment request given by
// --enrollment-request or --enrollment-request-file, or returns nil when neither is
// given. The request is parsed locally, so a malformed or forged one is refused
// before anything is sent. Errors never echo the request.
func readAccountEnrollmentRequest(cmd *cobra.Command) (*accountEnrollment, error) {
	text, file := accountEnrollmentRequest, accountEnrollmentRequestFile
	if text != "" && file != "" {
		return nil, fmt.Errorf("--enrollment-request and --enrollment-request-file are mutually exclusive")
	}
	if file != "" {
		var err error
		if text, err = readEnrollmentRequestFile(cmd, file); err != nil {
			return nil, err
		}
	}
	if text == "" {
		return nil, nil
	}
	if len(text) > maxEnrollmentRequestInput {
		return nil, fmt.Errorf("the enrollment request is longer than %d bytes", maxEnrollmentRequestInput)
	}
	parsed, err := softauthn.ParseEnrollmentRequest(text)
	if errors.Is(err, softauthn.ErrEnrollmentRequestVersion) {
		return nil, errors.New("the enrollment request was made by an older cfg and names no tenant, so the controller " +
			"refuses it; on the agent host make a new request with a current cfg ('cfg authenticator request <name> " +
			"--account <username> --tenant-id <tenant>'); nothing was sent")
	}
	if err != nil {
		return nil, fmt.Errorf("the enrollment request is not valid: it must be the %s... text that "+
			"'cfg authenticator request' printed, complete and unchanged; nothing was sent", softauthn.EnrollmentRequestPrefix)
	}
	return &accountEnrollment{text: strings.TrimSpace(text), parsed: parsed}, nil
}

// readEnrollmentRequestFile reads the request from file, or from standard input for "-".
func readEnrollmentRequestFile(cmd *cobra.Command, file string) (string, error) {
	if file != "-" {
		raw, err := readBoundedFile("--enrollment-request-file", file, maxEnrollmentRequestInput)
		return string(raw), err
	}
	raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxEnrollmentRequestInput+1))
	if err != nil {
		return "", fmt.Errorf("--enrollment-request-file -: failed to read standard input")
	}
	if len(raw) > maxEnrollmentRequestInput {
		return "", fmt.Errorf("the enrollment request is longer than %d bytes", maxEnrollmentRequestInput)
	}
	return string(raw), nil
}

// maxEnrollmentRequestInput bounds the request text read from a flag, a file or stdin.
const maxEnrollmentRequestInput = 2 * softauthn.MaxEnrollmentRequestLen

// printApprovedAccount reports an account created from an enrollment request. It never
// prints an enrollment link: the controller mints none for a request, and one that does
// anyway is an error, not output.
//
// After a re-key (reset) it reminds the operator that a credential reset clears the
// account's software-authenticator flag. The create response does not say whether the
// flag was set before, so the reminder states the rule rather than claiming it was
// cleared. In --json mode it goes to stderr, so stdout stays the controller's response.
func printApprovedAccount(cmd *cobra.Command, sent *softauthn.EnrollmentRequest, result *apiAccountCreateResponse, reset bool) error {
	if err := checkApprovedAccount(sent, result); err != nil {
		return err
	}
	key := result.EnrollmentKey
	if accountJSONOutput {
		if err := json.NewEncoder(cmd.OutOrStdout()).Encode(result); err != nil {
			return err
		}
		if reset {
			printFlagClearedReminder(cmd.ErrOrStderr(), result.Username)
		}
		return nil
	}
	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "Account provisioned: %s\n", result.Username)
	printAccountInfo(cmd, &result.apiAccountInfo)
	_, _ = fmt.Fprintf(out, "\n  Approved key fingerprint: %s\n", logging.SanitizeLogValue(key.Fingerprint))
	_, _ = fmt.Fprintf(out, "  No enrollment link was issued: the agent registers with 'cfg authenticator enroll'.\n")
	if reset {
		_, _ = fmt.Fprintln(out)
		printFlagClearedReminder(out, result.Username)
	}
	return nil
}

// printFlagClearedReminder says that a credential reset clears the
// software-authenticator flag and names the command that sets it again. It is true
// whether or not the flag was set before the reset.
func printFlagClearedReminder(out io.Writer, username string) {
	_, _ = fmt.Fprintf(out, "  A credential reset clears the account's software-authenticator flag; if it was set,\n"+
		"  a root-scope operator sets it again before the agent runs 'cfg authenticator enroll' (presence tap):\n"+
		"    cfg account software-authenticator %s --enabled=true\n", logging.SanitizeLogValue(username))
}

// checkApprovedAccount checks the controller's answer to a create that sent the
// enrollment request sent: no link was minted, and the approved key is the one sent.
// Each refusal names the command that undoes what the controller did.
func checkApprovedAccount(sent *softauthn.EnrollmentRequest, result *apiAccountCreateResponse) error {
	if result.EnrollmentMagicLink != "" {
		return fmt.Errorf("the controller issued an enrollment link for account %s although an enrollment request "+
			"was sent; the link was not printed. Revoke it with 'cfg account revoke-enrollment-link %s'",
			logging.SanitizeLogValue(result.Username), logging.SanitizeLogValue(result.Username))
	}
	key := result.EnrollmentKey
	if key == nil {
		return fmt.Errorf("the controller did not report an approved key for account %s; check it with 'cfg account get %s'",
			logging.SanitizeLogValue(result.Username), logging.SanitizeLogValue(result.Username))
	}
	if key.Fingerprint != sent.Fingerprint {
		return fmt.Errorf("the controller approved a key with fingerprint %s, not the requested %s; revoke it with "+
			"'cfg account revoke-enrollment-key %s'", logging.SanitizeLogValue(key.Fingerprint), sent.Fingerprint,
			logging.SanitizeLogValue(result.Username))
	}
	return nil
}

// printEnrollmentLink prints the single-use enrollment URL (<controller_url>/enroll/<token>).
// The token is printed once and never logged.
func printEnrollmentLink(cmd *cobra.Command, baseURL, token string) {
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\n  Enrollment link: %s/enroll/%s\n", strings.TrimRight(baseURL, "/"), token)
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  (shown once — share with the account holder via a secure channel)\n")
}

func runAccountList(cmd *cobra.Command, args []string) error {
	client, err := getAccountClient()
	if err != nil {
		return err
	}

	accounts, err := client.AccountList(context.Background())
	if err != nil {
		return fmt.Errorf("failed to list accounts: %w", err)
	}

	if accountJSONOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(accounts)
	}

	if len(accounts) == 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No accounts found.")
		return nil
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Accounts (%d):\n\n", len(accounts))
	for i, a := range accounts {
		printAccountListEntry(cmd.OutOrStdout(), i+1, a)
	}
	return nil
}

// printAccountListEntry prints one account of the list.
func printAccountListEntry(out io.Writer, n int, a apiAccountInfo) {
	_, _ = fmt.Fprintf(out, "  [%d] %s\n", n, a.Username)
	if a.RootScope {
		_, _ = fmt.Fprintf(out, "      Scope:       root\n")
	}
	if a.TenantID != "" {
		_, _ = fmt.Fprintf(out, "      Tenant:      %s\n", a.TenantID)
	}
	if a.Disabled {
		_, _ = fmt.Fprintf(out, "      Disabled:    true\n")
	}
	if len(a.Permissions) > 0 {
		_, _ = fmt.Fprintf(out, "      Permissions: %s\n", strings.Join(a.Permissions, ", "))
	}
	if a.HasOutstandingEnrollmentLink {
		_, _ = fmt.Fprintf(out, "      Enrollment:  link outstanding\n")
	}
	if a.EnrollmentKey != nil {
		_, _ = fmt.Fprintf(out, "      Enrollment:  %s\n", enrollmentKeyLine(a.EnrollmentKey))
	}
	_, _ = fmt.Fprintln(out)
}

func runAccountGet(cmd *cobra.Command, args []string) error {
	username := args[0]
	client, err := getAccountClient()
	if err != nil {
		return err
	}

	acct, err := client.AccountGet(context.Background(), username)
	if err != nil {
		return fmt.Errorf("failed to get account: %w", err)
	}

	if accountJSONOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(acct)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Account: %s\n", acct.Username)
	printAccountInfo(cmd, acct)
	return nil
}

// accountUpdateRequestFromFlags is the update request the flags describe, or the refusal of a
// flag combination that must not be sent.
func accountUpdateRequestFromFlags() (*apiAccountUpdateRequest, error) {
	if accountUpdateRevokeSetUp && accountDisabled != "true" && len(accountPermissions) == 0 {
		return nil, fmt.Errorf("--revoke-set-up needs --disabled=true or --permission: only a change that can remove access revokes what the person set up (nothing was sent)")
	}
	req := &apiAccountUpdateRequest{ResetCredentials: accountResetCredentials, RevokeSetUp: accountUpdateRevokeSetUp}
	if len(accountPermissions) > 0 {
		perms := accountPermissions
		req.Permissions = &perms
	}
	switch accountDisabled {
	case "":
	case "true", "false":
		b := accountDisabled == "true"
		req.Disabled = &b
	default:
		return nil, fmt.Errorf("--disabled must be 'true' or 'false'")
	}
	return req, nil
}

func runAccountUpdate(cmd *cobra.Command, args []string) error {
	username := args[0]

	req, err := accountUpdateRequestFromFlags()
	if err != nil {
		return err
	}

	client, err := getAccountClient()
	if err != nil {
		return err
	}

	result, err := client.AccountUpdate(context.Background(), username, req)
	if err != nil {
		return fmt.Errorf("failed to update account: %w", err)
	}

	if err := printAccountUpdate(cmd, client.BaseURL(), result); err != nil {
		return err
	}
	if accountUpdateRevokeSetUp {
		return reportSetUpRevocation(cmd, username, result.apiSetUpRevocation, true, false)
	}
	return nil
}

// printAccountUpdate prints the updated account as JSON or text.
func printAccountUpdate(cmd *cobra.Command, baseURL string, result *apiAccountCreateResponse) error {
	if accountJSONOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Account updated: %s\n", result.Username)
	printAccountInfo(cmd, &result.apiAccountInfo)
	if result.EnrollmentMagicLink != "" {
		printEnrollmentLink(cmd, baseURL, result.EnrollmentMagicLink)
	}
	return nil
}

func runAccountDelete(cmd *cobra.Command, args []string) error {
	username := args[0]

	if err := confirmDestructive(cmd,
		fmt.Sprintf("Delete account %q and revoke all bound certificates and sessions?", username),
		accountForce); err != nil {
		return err
	}

	client, err := getAccountClient()
	if err != nil {
		return err
	}

	rev, err := client.AccountDelete(context.Background(), username, accountDeleteRevokeSetUp)
	if err != nil {
		return fmt.Errorf("failed to delete account: %w", err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Account deleted: %s\n", username)
	if accountDeleteRevokeSetUp {
		return reportSetUpRevocation(cmd, username, rev, true, true)
	}
	return nil
}

func runAccountBindCert(cmd *cobra.Command, args []string) error {
	username := args[0]

	client, err := getAccountClient()
	if err != nil {
		return err
	}

	req := &apiBindCertRequest{
		Serial:      accountCertSerial,
		Fingerprint: accountCertFingerprint,
		Label:       accountCertLabel,
	}

	binding, err := client.AccountBindCert(context.Background(), username, req)
	if err != nil {
		return fmt.Errorf("failed to bind certificate: %w", err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Certificate bound to %s\n", username)
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Serial:   %s\n", binding.Serial)
	if binding.Fingerprint != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Fingerprint: %s\n", binding.Fingerprint)
	}
	if binding.Label != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Label:    %s\n", binding.Label)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Bound at: %s\n", binding.BoundAt)
	return nil
}

func runAccountCerts(cmd *cobra.Command, args []string) error {
	username := args[0]

	client, err := getAccountClient()
	if err != nil {
		return err
	}

	bindings, err := client.AccountListCerts(context.Background(), username)
	if err != nil {
		return fmt.Errorf("failed to list certificate bindings: %w", err)
	}

	if accountJSONOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(bindings)
	}

	if len(bindings) == 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "No certificate bindings for %s.\n", username)
		return nil
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Certificate bindings for %s (%d):\n\n", username, len(bindings))
	for i, b := range bindings {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  [%d] Serial:   %s\n", i+1, b.Serial)
		if b.Fingerprint != "" {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Fingerprint: %s\n", b.Fingerprint)
		}
		if b.Label != "" {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Label:    %s\n", b.Label)
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Bound at: %s\n", b.BoundAt)
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Last used: %s\n", certBindingLastUsedDisplay(b.LastUsedAt))
		_, _ = fmt.Fprintln(cmd.OutOrStdout())
	}
	return nil
}

func runAccountRevokeCert(cmd *cobra.Command, args []string) error {
	username := args[0]
	serial := args[1]

	if err := confirmDestructive(cmd,
		fmt.Sprintf("Revoke certificate %q bound to account %q? (this is irreversible)", serial, username),
		accountForce); err != nil {
		return err
	}

	client, err := getAccountClient()
	if err != nil {
		return err
	}

	if err := client.AccountRevokeCert(context.Background(), username, serial); err != nil {
		return fmt.Errorf("failed to revoke certificate: %w", err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Certificate revoked: %s (account: %s)\n", serial, username)
	return nil
}

// accountRevokeEnrollmentLinkCmd implements cfg account revoke-enrollment-link.
var accountRevokeEnrollmentLinkCmd = &cobra.Command{
	Use:   "revoke-enrollment-link <username>",
	Short: "Revoke an account's outstanding enrollment link",
	Long: `Revoke the outstanding enrollment link of an account, so a leaked link can no
longer be used to enroll.

Revoking touches nothing else: the account's passkeys, bound certificates and
sessions keep working. For a person account a new link is issued with:
  cfg account update <username> --reset-credentials
That is a full credential reset: it also removes the account's passkeys and
ends its web sessions. An agent account gets no link: it is re-keyed with a new
enrollment request ('cfg account create --enrollment-request-file <file>
--reset-credentials'), and setting its software-authenticator flag revokes any
link still outstanding.

Examples:
  cfg account revoke-enrollment-link alice`,
	Args: accountUsernameArgs(1),
	RunE: runAccountRevokeEnrollmentLink,
}

func runAccountRevokeEnrollmentLink(cmd *cobra.Command, args []string) error {
	username := args[0]

	client, err := getAccountClient()
	if err != nil {
		return err
	}

	if err := client.AccountRevokeEnrollmentLink(context.Background(), username); err != nil {
		return fmt.Errorf("failed to revoke enrollment link: %w", err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Enrollment link revoked (account: %s)\n", username)
	return nil
}

// accountRevokeEnrollmentKeyCmd implements cfg account revoke-enrollment-key.
var accountRevokeEnrollmentKeyCmd = &cobra.Command{
	Use:   "revoke-enrollment-key <username>",
	Short: "Revoke an account's approved, not yet registered authenticator key",
	Long: `Revoke the authenticator key an administrator approved for an agent account, so the
agent can no longer enroll with it. The revocation is audited.

It applies only while the key is not registered. Revoking touches nothing else: the
account's passkeys, bound certificates and sessions keep working. A new key is
approved by 'cfg account create --enrollment-request-file <file>'; no reset is
needed, because the account holds no passkey while its key is pending.

Examples:
  cfg account revoke-enrollment-key agent-1-acme`,
	Args: accountUsernameArgs(1),
	RunE: runAccountRevokeEnrollmentKey,
}

func runAccountRevokeEnrollmentKey(cmd *cobra.Command, args []string) error {
	username := args[0]

	client, err := getAccountClient()
	if err != nil {
		return err
	}

	if err := client.AccountRevokeEnrollmentKey(context.Background(), username); err != nil {
		return fmt.Errorf("failed to revoke enrollment key: %w", err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Approved enrollment key revoked (account: %s)\n", username)
	return nil
}

func runAccountRotateCert(cmd *cobra.Command, args []string) error {
	username := args[0]
	oldSerial := args[1]

	// Rotation revokes the old serial through the CA and adds it to the CRL —
	// irreversible, exactly like revoke-cert, so it takes the same guard.
	if err := confirmDestructive(cmd,
		fmt.Sprintf("Rotate account %q from certificate %q to %q? The old certificate is revoked (this is irreversible)",
			username, oldSerial, accountCertNewSerial),
		accountForce); err != nil {
		return err
	}

	client, err := getAccountClient()
	if err != nil {
		return err
	}

	req := &apiRotateCertRequest{
		Serial:      accountCertNewSerial,
		Fingerprint: accountCertFingerprint,
	}

	if err := client.AccountRotateCert(context.Background(), username, oldSerial, req); err != nil {
		return fmt.Errorf("failed to rotate certificate: %w", err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Certificate rotated for %s\n", username)
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Old serial: %s (revoked)\n", oldSerial)
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  New serial: %s (bound)\n", accountCertNewSerial)
	return nil
}

// printAccountInfo writes the standard account info block to cmd's output.
func printAccountInfo(cmd *cobra.Command, a *apiAccountInfo) {
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  ID:          %s\n", a.ID)
	if a.RootScope {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Scope:       root\n")
	}
	if a.TenantID != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Tenant:      %s\n", a.TenantID)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Disabled:    %v\n", a.Disabled)
	if len(a.Permissions) > 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Permissions: %s\n", strings.Join(a.Permissions, ", "))
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Created:     %s\n", a.CreatedAt)
	if a.HasOutstandingEnrollmentLink {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Enrollment:  link outstanding\n")
	}
	if a.EnrollmentKey != nil {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Enrollment:  %s\n", enrollmentKeyLine(a.EnrollmentKey))
	}
}
