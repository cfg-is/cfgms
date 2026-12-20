// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/spf13/cobra"

	"github.com/cfgis/cfgms/pkg/softauthn"
)

func init() {
	authenticatorCmd.AddCommand(newAuthenticatorRequestCmd())
}

// accountUsernameRE mirrors the controller's account username rule (usernameRegex and
// validateUsername in features/controller/api/handlers_accounts.go), so a request is never
// built for a name the controller refuses: as the <username> of a cfg account verb (a dot
// segment such as ".." would otherwise be cleaned out of the request path by the router),
// or as the X-Enrollment-Account header of enroll. It is a copy because that rule is
// unexported in the controller API package, which cmd/cfg does not import outside its
// tests, and no pkg/ package holds it. Use checkAccountUsername; do not copy the pattern.
var accountUsernameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$`)

// checkAccountUsername refuses a name that is not an account username. what names the
// input in the message (a flag or an argument); the value itself is not echoed.
func checkAccountUsername(what, name string) error {
	if !accountUsernameRE.MatchString(name) {
		return fmt.Errorf("%s must be an account username: 3-64 characters: alphanumerics, '.', '_', '-', "+
			"starting with an alphanumeric", what)
	}
	return nil
}

// validateEnrollAccount applies the controller's username rule to --account. The
// message does not echo the value.
func validateEnrollAccount(account string) error {
	if account == "" {
		return errors.New("--account is required: the username of the agent account an administrator approves the key for")
	}
	return checkAccountUsername("--account", account)
}

// validateEnrollScope reads --tenant-id and --root-scope: exactly one must be given,
// and the tenant ID must be one an enrollment request can carry. The message does not
// echo the value.
func validateEnrollScope(tenantID string, rootScope bool) (softauthn.EnrollmentScope, error) {
	scope := softauthn.EnrollmentScope{TenantID: tenantID, RootScope: rootScope}
	switch {
	case rootScope && tenantID != "":
		return scope, errors.New("--tenant-id and --root-scope are mutually exclusive")
	case !rootScope && tenantID == "":
		return scope, errors.New("--tenant-id is required (or --root-scope for a root agent account): the tenant of the " +
			"agent account; the controller refuses to approve the request for an account in any other tenant")
	case scope.Validate() != nil:
		return scope, fmt.Errorf("--tenant-id must be a tenant ID: 1-%d characters of printable ASCII without whitespace",
			softauthn.MaxEnrollmentTenantIDLen)
	}
	return scope, nil
}

// enrollScopeText is the tenant a scope names, or "root scope", for a printed line.
// The tenant ID is printable ASCII (softauthn.EnrollmentScope.Validate).
func enrollScopeText(scope softauthn.EnrollmentScope) string {
	if scope.RootScope {
		return "root scope"
	}
	return scope.TenantID
}

// enrollScopeWhere is "tenant <id>" or "root scope", for a sentence.
func enrollScopeWhere(scope softauthn.EnrollmentScope) string {
	if scope.RootScope {
		return "root scope"
	}
	return "tenant " + scope.TenantID
}

// authenticatorRequestOutput is the --json form of `cfg authenticator request`. Every
// field is public: the request is a signed statement of the public key.
type authenticatorRequestOutput struct {
	Account string `json:"account"`
	// TenantID is the tenant the request was made for; RootScope is set instead for a
	// root agent account. Exactly one is present.
	TenantID          string `json:"tenant_id,omitempty"`
	RootScope         bool   `json:"root_scope,omitempty"`
	Authenticator     string `json:"authenticator"`
	CredentialID      string `json:"credential_id"`
	Fingerprint       string `json:"fingerprint"`
	EnrollmentRequest string `json:"enrollment_request"`
	// OutputFile is the path --output wrote the request to, when it was given.
	OutputFile string `json:"output_file,omitempty"`
}

// newAuthenticatorRequestCmd builds `cfg authenticator request`.
func newAuthenticatorRequestCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "request <name> --account <username> (--tenant-id <tenant> | --root-scope)",
		Short: "Build the enrollment request an administrator approves for an authenticator",
		Long: `Builds a signed enrollment request for the named software authenticator: its public
key and credential ID, bound to this authenticator's relying party, to the
account name given and to the tenant the account is in (--tenant-id, or
--root-scope for a root agent account; exactly one is required), and signed by
the key itself. The controller refuses to approve the request for an account in
any other tenant. Give the request to an administrator, who approves it with:
  cfg account create --enrollment-request-file <file>
and then run 'cfg authenticator enroll <name>' here.

The request holds nothing secret and can travel over any channel. Its
fingerprint (four groups of four characters) is shown on both sides: the
administrator must compare the fingerprint cfg shows against this one, over a
channel that is not the one that carried the request, before approving.

The account name must be a controller account username (3-64 characters:
alphanumerics, '.', '_', '-', starting with an alphanumeric); it is checked before
anything is built. It and the tenant are stored in the authenticator's record, so
enroll knows them and refuses to register in another tenant.
The request is refused for an authenticator that is already registered. It works for
every key protection (store, keychain, platform, tpm); a non-exportable key is
only asked to sign.

The tenant (or "root scope") is printed beside the fingerprint. --output writes
the request text to a new file (mode 0600; an existing file is never overwritten)
and prints only the fingerprint, the tenant and the path.
With --json the full object is printed, request text included, and with --output
its output_file names the file.

Examples:
  cfg authenticator request agent-1 --account agent-1-acme --tenant-id acme-corp
  cfg authenticator request agent-1 --account agent-1-acme --tenant-id acme-corp --output ./agent-1.request
  cfg authenticator request agent-1 --account agent-1-acme --tenant-id acme-corp --json
  cfg authenticator request root-agent-1 --account root-agent-1 --root-scope`,
		Args: cobra.ExactArgs(1),
		RunE: runAuthenticatorRequest,
	}
	c.Flags().String("account", "", "username of the agent account the key is to be approved for (required; 3-64 characters: alphanumerics, '.', '_', '-')")
	c.Flags().String("tenant-id", "", "tenant of the agent account (required unless --root-scope)")
	c.Flags().Bool("root-scope", false, "the agent account is a root-scope account (mutually exclusive with --tenant-id)")
	c.Flags().Bool("json", false, "output as JSON")
	c.Flags().String("output", "", "write the request text to this new file instead of printing it")
	return c
}

// builtAuthenticatorRequest is an enrollment request built for a loaded record.
type builtAuthenticatorRequest struct {
	store   *CredentialStore
	rec     *authenticatorRecord
	account string
	scope   softauthn.EnrollmentScope
	text    string
	req     *softauthn.EnrollmentRequest
}

func runAuthenticatorRequest(cmd *cobra.Command, args []string) error {
	name := args[0]
	if err := validateAuthenticatorName(name); err != nil {
		return err
	}
	account, _ := cmd.Flags().GetString("account")
	tenantID, _ := cmd.Flags().GetString("tenant-id")
	rootScope, _ := cmd.Flags().GetBool("root-scope")
	asJSON, _ := cmd.Flags().GetBool("json")
	outPath, _ := cmd.Flags().GetString("output")
	if err := validateEnrollAccount(account); err != nil {
		return err
	}
	scope, err := validateEnrollScope(tenantID, rootScope)
	if err != nil {
		return err
	}

	ctx := context.Background()
	built, err := buildAuthenticatorRequest(ctx, name, account, scope)
	if err != nil {
		return err
	}
	if err := storeAuthenticatorRequest(ctx, built, outPath); err != nil {
		return err
	}
	return printAuthenticatorRequest(cmd.OutOrStdout(), built, outPath, asJSON)
}

// buildAuthenticatorRequest loads the record, refuses a registered one and signs the
// request with the record's key, whatever its protection.
func buildAuthenticatorRequest(ctx context.Context, name, account string, scope softauthn.EnrollmentScope) (*builtAuthenticatorRequest, error) {
	store, err := newCredentialStore()
	if err != nil {
		return nil, fmt.Errorf("failed to open credential store: %w", err)
	}
	rec, err := loadAuthenticatorRecord(ctx, store, name)
	if err != nil {
		return nil, err
	}
	return requestForRecord(store, rec, account, scope)
}

// requestForRecord refuses a registered record and signs the enrollment request for
// account in the tenant (or root scope) scope names with the record's key, whatever its
// protection. `cfg authenticator request` and `cfg account create
// --enroll-authenticator` both build their request here.
func requestForRecord(store *CredentialStore, rec *authenticatorRecord, account string, scope softauthn.EnrollmentScope) (*builtAuthenticatorRequest, error) {
	if rec.Registered {
		return nil, fmt.Errorf("authenticator %q is already registered with a controller: an enrollment request is for a "+
			"first registration; create a new authenticator to enroll another", rec.Name)
	}
	signer, err := rec.signer()
	if err != nil {
		return nil, err
	}
	text, req, err := softauthn.NewEnrollmentRequest(signer, rec.RPID, account, scope, rec.CredentialID)
	if err != nil {
		return nil, fmt.Errorf("authenticator %q: could not build the enrollment request: %w", rec.Name, err)
	}
	return &builtAuthenticatorRequest{store: store, rec: rec, account: account, scope: scope, text: text, req: req}, nil
}

// storeAuthenticatorRequest writes the request to outPath when one is given, then keeps
// the account and its tenant in the record for enroll. A record that cannot be saved
// takes the file back, so a refused request leaves nothing behind.
func storeAuthenticatorRequest(ctx context.Context, b *builtAuthenticatorRequest, outPath string) error {
	if outPath != "" {
		if err := writeNewFile(outPath, []byte(b.text+"\n")); err != nil {
			return err
		}
	}
	b.rec.EnrollAccount = b.account
	b.rec.EnrollTenantID, b.rec.EnrollRootScope = b.scope.TenantID, b.scope.RootScope
	if err := saveAuthenticatorRecord(ctx, b.store, b.rec); err != nil {
		if outPath != "" {
			_ = os.Remove(outPath)
		}
		return fmt.Errorf("the enrollment request was built but the local record was not updated: %w", err)
	}
	return nil
}

// printAuthenticatorRequest writes the result in the form asked for. Everything it
// prints is public.
func printAuthenticatorRequest(out io.Writer, b *builtAuthenticatorRequest, outPath string, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(authenticatorRequestOutput{
			Account:           b.account,
			TenantID:          b.scope.TenantID,
			RootScope:         b.scope.RootScope,
			Authenticator:     b.rec.Name,
			CredentialID:      base64.RawURLEncoding.EncodeToString(b.rec.CredentialID),
			Fingerprint:       b.req.Fingerprint,
			EnrollmentRequest: b.text,
			OutputFile:        outPath,
		})
	}
	if outPath != "" {
		_, _ = fmt.Fprintf(out, "Fingerprint: %s\n", b.req.Fingerprint)
		_, _ = fmt.Fprintf(out, "Tenant: %s\n", enrollScopeText(b.scope))
		_, _ = fmt.Fprintf(out, "Enrollment request written to %s\n", outPath)
		return nil
	}
	_, _ = fmt.Fprintln(out, b.text)
	_, _ = fmt.Fprintf(out, "Fingerprint: %s\n", b.req.Fingerprint)
	_, _ = fmt.Fprintf(out, "Tenant: %s\n", enrollScopeText(b.scope))
	_, _ = fmt.Fprintf(out, "Give the request to an administrator to approve for account %s in %s, and compare the "+
		"fingerprint the administrator sees with the one above.\n", b.account, enrollScopeWhere(b.scope))
	return nil
}

// writeNewFile writes data to a file that must not exist yet, with mode 0600.
func writeNewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator-supplied output path
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("--output %s already exists; it is never overwritten", path)
		}
		return fmt.Errorf("--output: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("--output: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("--output: %w", err)
	}
	return nil
}
