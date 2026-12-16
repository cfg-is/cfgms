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

// enrollAccountUsernameRE mirrors the controller's account username rule
// (usernameRegex and validateUsername in features/controller/api/handlers_accounts.go),
// so a request is never built for a name the controller refuses as an account or as
// the X-Enrollment-Account header of enroll. It is a copy because that rule is
// unexported in the controller API package, which cmd/cfg does not import outside its
// tests, and no pkg/ package holds it.
var enrollAccountUsernameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$`)

// validateEnrollAccount applies the controller's username rule to --account. The
// message does not echo the value.
func validateEnrollAccount(account string) error {
	if account == "" {
		return errors.New("--account is required: the username of the agent account an administrator approves the key for")
	}
	if !enrollAccountUsernameRE.MatchString(account) {
		return errors.New("--account must be an account username: 3-64 characters: alphanumerics, '.', '_', '-', " +
			"starting with an alphanumeric")
	}
	return nil
}

// authenticatorRequestOutput is the --json form of `cfg authenticator request`. Every
// field is public: the request is a signed statement of the public key.
type authenticatorRequestOutput struct {
	Account           string `json:"account"`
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
		Use:   "request <name> --account <username>",
		Short: "Build the enrollment request an administrator approves for an authenticator",
		Long: `Builds a signed enrollment request for the named software authenticator: its public
key and credential ID, bound to this authenticator's relying party and to the
account name given, and signed by the key itself. Give the request to an
administrator, who approves it with:
  cfg account create --enrollment-request-file <file>
and then run 'cfg authenticator enroll <name>' here.

The request holds nothing secret and can travel over any channel. Its
fingerprint (four groups of four characters) is shown on both sides: the
administrator must compare the fingerprint cfg shows against this one, over a
channel that is not the one that carried the request, before approving.

The account name must be a controller account username (3-64 characters:
alphanumerics, '.', '_', '-', starting with an alphanumeric); it is checked before
anything is built. It is stored in the authenticator's record, so enroll knows it.
The request is refused for an authenticator that is already registered. It works for
every key protection (store, keychain, platform, tpm); a non-exportable key is
only asked to sign.

--output writes the request text to a new file (mode 0600; an existing file is
never overwritten) and prints only the fingerprint and the path.
With --json the full object is printed, request text included, and with --output
its output_file names the file.

Examples:
  cfg authenticator request agent-1 --account agent-1-acme
  cfg authenticator request agent-1 --account agent-1-acme --output ./agent-1.request
  cfg authenticator request agent-1 --account agent-1-acme --json`,
		Args: cobra.ExactArgs(1),
		RunE: runAuthenticatorRequest,
	}
	c.Flags().String("account", "", "username of the agent account the key is to be approved for (required; 3-64 characters: alphanumerics, '.', '_', '-')")
	c.Flags().Bool("json", false, "output as JSON")
	c.Flags().String("output", "", "write the request text to this new file instead of printing it")
	return c
}

// builtAuthenticatorRequest is an enrollment request built for a loaded record.
type builtAuthenticatorRequest struct {
	store   *CredentialStore
	rec     *authenticatorRecord
	account string
	text    string
	req     *softauthn.EnrollmentRequest
}

func runAuthenticatorRequest(cmd *cobra.Command, args []string) error {
	name := args[0]
	if err := validateAuthenticatorName(name); err != nil {
		return err
	}
	account, _ := cmd.Flags().GetString("account")
	asJSON, _ := cmd.Flags().GetBool("json")
	outPath, _ := cmd.Flags().GetString("output")
	if err := validateEnrollAccount(account); err != nil {
		return err
	}

	ctx := context.Background()
	built, err := buildAuthenticatorRequest(ctx, name, account)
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
func buildAuthenticatorRequest(ctx context.Context, name, account string) (*builtAuthenticatorRequest, error) {
	store, err := newCredentialStore()
	if err != nil {
		return nil, fmt.Errorf("failed to open credential store: %w", err)
	}
	rec, err := loadAuthenticatorRecord(ctx, store, name)
	if err != nil {
		return nil, err
	}
	return requestForRecord(store, rec, account)
}

// requestForRecord refuses a registered record and signs the enrollment request for
// account with the record's key, whatever its protection. `cfg authenticator request`
// and `cfg account create --enroll-authenticator` both build their request here.
func requestForRecord(store *CredentialStore, rec *authenticatorRecord, account string) (*builtAuthenticatorRequest, error) {
	if rec.Registered {
		return nil, fmt.Errorf("authenticator %q is already registered with a controller: an enrollment request is for a "+
			"first registration; create a new authenticator to enroll another", rec.Name)
	}
	signer, err := rec.signer()
	if err != nil {
		return nil, err
	}
	text, req, err := softauthn.NewEnrollmentRequest(signer, rec.RPID, account, rec.CredentialID)
	if err != nil {
		return nil, fmt.Errorf("authenticator %q: could not build the enrollment request: %w", rec.Name, err)
	}
	return &builtAuthenticatorRequest{store: store, rec: rec, account: account, text: text, req: req}, nil
}

// storeAuthenticatorRequest writes the request to outPath when one is given, then keeps
// the account in the record for enroll. A record that cannot be saved takes the file
// back, so a refused request leaves nothing behind.
func storeAuthenticatorRequest(ctx context.Context, b *builtAuthenticatorRequest, outPath string) error {
	if outPath != "" {
		if err := writeNewFile(outPath, []byte(b.text+"\n")); err != nil {
			return err
		}
	}
	b.rec.EnrollAccount = b.account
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
			Authenticator:     b.rec.Name,
			CredentialID:      base64.RawURLEncoding.EncodeToString(b.rec.CredentialID),
			Fingerprint:       b.req.Fingerprint,
			EnrollmentRequest: b.text,
			OutputFile:        outPath,
		})
	}
	if outPath != "" {
		_, _ = fmt.Fprintf(out, "Fingerprint: %s\n", b.req.Fingerprint)
		_, _ = fmt.Fprintf(out, "Enrollment request written to %s\n", outPath)
		return nil
	}
	_, _ = fmt.Fprintln(out, b.text)
	_, _ = fmt.Fprintf(out, "Fingerprint: %s\n", b.req.Fingerprint)
	_, _ = fmt.Fprintf(out, "Give the request to an administrator to approve for account %s, and compare the fingerprint "+
		"the administrator sees with the one above.\n", b.account)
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
