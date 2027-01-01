// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package cmd implements the CLI commands for cfg
package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
)

var (
	credentialRequestSigningCertAPIURL      string
	credentialRequestSigningCertTLSInsecure bool
	credentialRequestSigningCertServerName  string
	credentialRequestSigningCertKeyOut      string
	credentialRequestSigningCertCertOut     string
	credentialRequestSigningCertExportPlain bool
)

// credentialCmd is the parent command: cfg credential ...
var credentialCmd = &cobra.Command{
	Use:   "credential",
	Short: "Manage CFGMS operator credentials",
}

// credentialRequestSigningCertCmd implements cfg credential request-signing-cert.
var credentialRequestSigningCertCmd = &cobra.Command{
	Use:   "request-signing-cert",
	Short: "Generate a payload-signing keypair and request a signed certificate",
	Long: `Generates an ECDSA P-256 keypair locally and submits only the public key to
the controller's CSR-based issuance endpoint, which signs it into a
payload-signing certificate. The private key never leaves this machine.

The private key is persisted encrypted at rest through the same machine-bound
credential store 'cfg connect' uses for the admin bundle — no cleartext key is
written to disk. The issued certificate, which carries no secret, is always
written to the credential's default path (below), which is the file signing
commands read; --cert-out <path> writes an extra copy to <path>. When
CFGMS_SIGNING_CERT names another file, signing commands read that file instead
and use the new certificate only once it is unset or that file is updated.

Stewards accept a new certificate after their next signer roster refresh, up to
5 minutes after it is issued; until then they refuse commands signed with it.

This is a new, separate credential from the mTLS admin bundle used to
authenticate cfg itself (see 'cfg connect'): it exists specifically to sign
operatorpayload.Envelopes (a future 'cfg payload sign' command), never for
mTLS session authentication.

Without --authenticator, the credential is stored per controller connection: by
default the key is named
signing-key.<active connection> and the certificate is written to
<user config dir>/cfgms/signing-cert.<active connection>.pem, and signing commands
('cfg steward exec', 'cfg steward run-command', 'cfg steward service|process')
pick it automatically while that connection is active. Without a session the
legacy name signing-key is used. --signing-credential <name> stores (and later
selects) the credential under an explicit name instead.

A connection whose name begins with authenticator. (in any letter case) keeps its
credential apart from the authenticators' credentials: the key is named
signing-key._connection.<connection> and the certificate
signing-cert._connection.<connection>.pem. The same holds for a connection name that
begins with _connection. itself. A credential such a connection stored earlier under
signing-key.<connection> is not chosen; run this command again to create its own.

Under --authenticator <name> (or CFGMS_AUTHENTICATOR) the credential belongs to
that authenticator's identity, not to the active connection: the key is named
signing-key.authenticator.<name>, the certificate is written to
<user config dir>/cfgms/signing-cert.authenticator.<name>.pem, and signing
commands run with the same --authenticator pick it automatically. The stored
'cfg connect' session and the legacy signing-key are not used then.

Run it with --bundle <path> (or CFGMS_ADMIN_BUNDLE): an admin mTLS bundle bound
to the account that holds the signing-credential:request permission. The
request needs Strong assurance and a fresh WebAuthn presence proof. A stored
'cfg login' / 'cfg connect' session is Basic and is not enough: its request
ends with an error that names --bundle. With the bundle, cfg runs the presence
relay: it prints a code and a confirmation URL, opens the URL in a browser when
it runs on a terminal (unless --no-browser is set), and waits until the account
has confirmed with its passkey.

Examples:
  cfg credential request-signing-cert --bundle /etc/cfgms/admin.bundle.yaml
  cfg --authenticator ops-agent credential request-signing-cert
  cfg credential request-signing-cert --bundle /etc/cfgms/admin.bundle.yaml --cert-out ./signing-cert.pem
  cfg credential request-signing-cert --export-plaintext-key --key-out ./dev-signing-key.pem`,
	RunE: runCredentialRequestSigningCert,
}

func init() {
	credentialRequestSigningCertCmd.Flags().StringVar(&credentialRequestSigningCertAPIURL, "url", "", "Controller REST API URL (env: CFGMS_API_URL)")
	credentialRequestSigningCertCmd.Flags().BoolVar(&credentialRequestSigningCertTLSInsecure, "tls-insecure", false, "Skip TLS verification (development only)")
	credentialRequestSigningCertCmd.Flags().StringVar(&credentialRequestSigningCertServerName, "server-name", "", "Override TLS server name for certificate verification")
	credentialRequestSigningCertCmd.Flags().StringVar(&credentialRequestSigningCertKeyOut, "key-out", "", "path for the cleartext private key PEM export; requires --export-plaintext-key (default: <user config dir>/cfgms/<signing credential name>.pem)")
	credentialRequestSigningCertCmd.Flags().BoolVar(&credentialRequestSigningCertExportPlain, "export-plaintext-key", false, "also export the private key as a cleartext PEM file (development only; the key is always stored encrypted regardless)")
	credentialRequestSigningCertCmd.Flags().StringVar(&credentialRequestSigningCertCertOut, "cert-out", "", "also write a copy of the issued certificate PEM to this path; the certificate is always written to its default path, "+
		"which signing commands read: <user config dir>/cfgms/signing-cert.authenticator.<name>.pem under --authenticator <name>, "+
		"else signing-cert.<connection>.pem (signing-cert._connection.<connection>.pem when the connection name begins with authenticator. or _connection.); "+
		"signing-cert.pem for the legacy signing-key")
	credentialRequestSigningCertCmd.Flags().StringVar(&signingCredentialSelector, "signing-credential", "", "name the encrypted signing key is stored under; select it with the same flag when signing "+
		"(default: signing-key.authenticator.<name> under --authenticator <name>, else signing-key.<active connection>, "+
		"or signing-key._connection.<active connection> when the connection name begins with authenticator. or _connection., "+
		"or the legacy signing-key when no session is active)")

	credentialCmd.AddCommand(credentialRequestSigningCertCmd)
	rootCmd.AddCommand(credentialCmd)
}

// signingCredentialRequestBody mirrors api.SigningCredentialRequest on the controller.
// It has exactly one field, the caller-generated public key — there is no field
// capable of carrying a private key across the wire.
type signingCredentialRequestBody struct {
	PublicKeyPEM string `json:"public_key_pem"`
}

// signingCredentialResponseBody mirrors api.SigningCredentialResponse on the controller.
type signingCredentialResponseBody struct {
	CertificatePEM   string    `json:"certificate_pem"`
	CACertificatePEM string    `json:"ca_certificate_pem"`
	SerialNumber     string    `json:"serial_number"`
	ExpiresAt        time.Time `json:"expires_at"`
}

// errSigningCertNeedsBundle is returned when a stored session gets the controller's
// step-up challenge for the signing-credential request.
var errSigningCertNeedsBundle = errors.New("the signing-credential request needs Strong assurance with a presence tap; " +
	"a stored 'cfg login' / 'cfg connect' session is Basic and cannot provide it: " +
	"run 'cfg credential request-signing-cert --bundle <path>' with an admin bundle bound to your account")

// getCredentialAPIClient resolves the client for the signing-credential request. The
// presence gate on signing-credential:request is answered only for a Strong client: an
// admin bundle bound to an account runs the presence relay, an --authenticator session
// answers it itself. The controller challenges a stored bearer session, which is Basic,
// without presence="required"; that challenge ends in errSigningCertNeedsBundle.
func getCredentialAPIClient() (*APIClient, error) {
	apiURL := credentialRequestSigningCertAPIURL
	if apiURL == "" {
		apiURL = os.Getenv("CFGMS_API_URL")
	}
	tlsInsecure := credentialRequestSigningCertTLSInsecure
	if !tlsInsecure {
		tlsInsecure = os.Getenv("CFGMS_TLS_INSECURE") == "true"
	}
	client, err := requireSessionOrBundleClient(apiURL, tlsInsecure, credentialRequestSigningCertServerName)
	if err != nil {
		return nil, err
	}
	if client.holdsBearerSession() {
		client.onStepUpRequired = signingCertSessionStepUp(client.onStepUpRequired)
	}
	return client, nil
}

// signingCertSessionStepUp wraps a stored session's step-up callback: a challenge
// without presence="required" returns errSigningCertNeedsBundle, any other goes to next.
// It wraps the client after newSessionTokenClient built it, so it runs before the
// session client's own sessionStepUp and keeps this command's text.
func signingCertSessionStepUp(next stepUpFunc) stepUpFunc {
	return failNonPresenceStepUp(func(string) error { return errSigningCertNeedsBundle }, next)
}

// requestSigningCertificate submits pubPEM — the only field the request carries — to
// the CSR issuance endpoint and returns the issued certificate response.
func requestSigningCertificate(client *APIClient, pubPEM []byte) (signingCredentialResponseBody, error) {
	reqBody, err := json.Marshal(signingCredentialRequestBody{PublicKeyPEM: string(pubPEM)})
	if err != nil {
		return signingCredentialResponseBody{}, fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := client.doRequest(context.Background(), http.MethodPost, "/api/v1/signing-credential/request", bytes.NewReader(reqBody))
	if err != nil {
		return signingCredentialResponseBody{}, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		return signingCredentialResponseBody{}, fmt.Errorf("signing-credential request failed (%s): %s", resp.Status, string(body))
	}

	var envelope struct {
		Data signingCredentialResponseBody `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return signingCredentialResponseBody{}, fmt.Errorf("failed to parse response: %w", err)
	}
	return envelope.Data, nil
}

func runCredentialRequestSigningCert(cmd *cobra.Command, _ []string) error {
	ref, err := resolveSigningCredentialRef()
	if err != nil {
		return err
	}
	keyOutPath, certCopyPath, err := resolveSigningCredentialOutputPaths(ref)
	if err != nil {
		return err
	}

	// Open the encrypted credential store before generating or requesting
	// anything: the private key has no other durable home, so a store that
	// cannot be initialised must fail the command before it consumes a
	// WebAuthn presence ceremony and a controller-issued serial.
	credStore, err := newCredentialStore()
	if err != nil {
		return fmt.Errorf("failed to open credential store: %w", err)
	}

	// The keypair is generated locally; only the public half is ever marshaled
	// for the request below.
	priv, pubPEM, err := generateSigningKeypair()
	if err != nil {
		return err
	}

	client, err := getCredentialAPIClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	issued, err := requestSigningCertificate(client, pubPEM)
	if err != nil {
		return err
	}

	keyPEM, err := persistSigningCredential(credStore, ref, priv, issued)
	if err != nil {
		return err
	}

	// The credential is usable from here on: a failed --cert-out copy is reported after
	// the success output, so the operator still learns the serial, the selector and when
	// stewards accept it, and does not request (and tap for) a second certificate.
	copyErr := writeSigningCertCopyAndReport(cmd.OutOrStdout(), ref, certCopyPath, issued)

	// Cleartext export is opt-in only, and happens last so a failed export never
	// costs the operator the encrypted copy.
	if keyOutPath != "" {
		if err := writeCredentialFile(keyOutPath, keyPEM); err != nil {
			return errors.Join(copyErr, fmt.Errorf("failed to export cleartext private key: %w", err))
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(),
			"WARNING: cleartext private key exported to %s — it is unencrypted at rest; delete it once consumed\n", keyOutPath)
	}
	return copyErr
}

// generateSigningKeypair returns a fresh ECDSA P-256 key and the PEM of its public half.
func generateSigningKeypair() (*ecdsa.PrivateKey, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate signing keypair: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal public key: %w", err)
	}
	return priv, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), nil
}

// persistSigningCredential stores the private key encrypted under ref.KeyName and writes
// the issued certificate to ref.CertPath, the path signing commands read. It returns the
// private key PEM.
//
// The key is persisted before the certificate: it was generated locally and never
// transmitted, so if anything below fails the operator must still hold it — the
// controller has no copy to reissue from. It is stored encrypted at rest
// (machine-bound), never as a cleartext file.
func persistSigningCredential(credStore *CredentialStore, ref signingCredentialRef, priv *ecdsa.PrivateKey, issued signingCredentialResponseBody) ([]byte, error) {
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := credStore.Store(context.Background(), ref.KeyName, keyPEM); err != nil {
		return nil, fmt.Errorf("failed to store private key: %w", err)
	}
	if err := writeCredentialFile(ref.CertPath, []byte(issued.CertificatePEM)); err != nil {
		return nil, fmt.Errorf("failed to write certificate: %w", err)
	}
	return keyPEM, nil
}

// writeSigningCertCopyAndReport writes the --cert-out copy of the issued certificate when
// certCopyPath is set, prints the success output, and returns the copy's write error.
// The output names the copy only when it was written.
func writeSigningCertCopyAndReport(w io.Writer, ref signingCredentialRef, certCopyPath string, issued signingCredentialResponseBody) error {
	var copyErr error
	if certCopyPath != "" {
		if err := writeCredentialFile(certCopyPath, []byte(issued.CertificatePEM)); err != nil {
			copyErr = fmt.Errorf("the credential was issued and its certificate written to %s, but the --cert-out copy failed: %w",
				ref.CertPath, err)
			certCopyPath = ""
		}
	}
	printSigningCredentialIssued(w, ref, certCopyPath, issued)
	return copyErr
}

// signerRosterDelayNotice says when stewards start accepting a newly issued certificate:
// a steward accepts an operator signature only once its signer roster lists the
// certificate, and it refreshes that roster every 5 minutes.
const signerRosterDelayNotice = "Stewards accept this certificate after their next signer roster refresh, " +
	"up to 5 minutes from now; until then they refuse commands signed with it."

// printSigningCredentialIssued reports where the credential landed, the selector that
// signing commands use to pick it, and when stewards accept it.
func printSigningCredentialIssued(w io.Writer, ref signingCredentialRef, certCopyPath string, issued signingCredentialResponseBody) {
	_, _ = fmt.Fprintf(w, "Signing credential issued (serial: %s, expires: %s)\n",
		issued.SerialNumber, issued.ExpiresAt.Format(time.RFC3339))
	_, _ = fmt.Fprintf(w, "Private key: stored encrypted as credential %q\n", ref.KeyName)
	_, _ = fmt.Fprintf(w, "Certificate: %s\n", ref.CertPath)
	if certCopyPath != "" {
		_, _ = fmt.Fprintf(w, "Certificate copy (--cert-out): %s\n", certCopyPath)
	}
	_, _ = fmt.Fprintf(w, "Select this credential with: --signing-credential %s\n", ref.KeyName)
	if readPath := ref.certPathOverride(); !sameFilePath(readPath, ref.CertPath) && (certCopyPath == "" || !sameFilePath(readPath, certCopyPath)) {
		_, _ = fmt.Fprintf(w, "CFGMS_SIGNING_CERT is set: signing commands read the certificate from %s "+
			"and will not use this certificate until CFGMS_SIGNING_CERT is unset or that file is updated.\n", readPath)
	} else {
		printSigningCredentialAutoSelection(w, ref)
	}
	_, _ = fmt.Fprintln(w, signerRosterDelayNotice)
}

// printSigningCredentialAutoSelection says when signing commands pick the credential
// without --signing-credential.
func printSigningCredentialAutoSelection(w io.Writer, ref signingCredentialRef) {
	switch {
	case ref.Authenticator != "":
		_, _ = fmt.Fprintf(w, "It is chosen automatically while --authenticator %s (or %s=%s) is in effect.\n",
			ref.Authenticator, authenticatorEnvVar, ref.Authenticator)
	case ref.Connection != "":
		_, _ = fmt.Fprintf(w, "It is chosen automatically while connection %q is active.\n", ref.Connection)
	}
}

// writeCredentialFile creates path's parent directory (mode 0700) and writes data
// to it at mode 0600.
func writeCredentialFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil { // #nosec G301 -- 0700: traversable but private to the user
		return fmt.Errorf("create directory for %s: %w", path, err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil { // #nosec G306 -- 0600: private to the user
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// resolveSigningCredentialOutputPaths returns the cleartext key export path and the
// path of the extra certificate copy. The certificate is always written to
// ref.CertPath, the path signing commands read; certCopyPath is the --cert-out path
// when it names another file, else empty.
//
// keyPath is empty unless --export-plaintext-key was passed: the private key is
// stored encrypted by default, and a cleartext copy is written only on explicit
// opt-in. Passing --key-out without that opt-in is an error rather than a silent
// downgrade to a cleartext key on disk.
func resolveSigningCredentialOutputPaths(ref signingCredentialRef) (keyPath, certCopyPath string, err error) {
	if credentialRequestSigningCertKeyOut != "" && !credentialRequestSigningCertExportPlain {
		return "", "", fmt.Errorf(
			"--key-out writes an unencrypted private key: pass --export-plaintext-key to confirm, " +
				"or omit --key-out to keep the key encrypted in the credential store")
	}
	if credentialRequestSigningCertCertOut != "" && !sameFilePath(credentialRequestSigningCertCertOut, ref.CertPath) {
		certCopyPath = credentialRequestSigningCertCertOut
	}
	if credentialRequestSigningCertExportPlain {
		keyPath = credentialRequestSigningCertKeyOut
		if keyPath == "" {
			keyPath = filepath.Join(filepath.Dir(ref.CertPath), ref.KeyName+".pem")
		}
	}
	return keyPath, certCopyPath, nil
}

// sameFilePath reports whether a and b are the same file: os.SameFile when both exist
// (so links and case-insensitive names match), else the same name once made absolute
// and cleaned.
func sameFilePath(a, b string) bool {
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(infoA, infoB)
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA != nil || errB != nil {
		return filepath.Clean(a) == filepath.Clean(b)
	}
	return absA == absB
}
