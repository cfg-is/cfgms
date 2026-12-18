// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/spf13/cobra"

	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/softauthn"
	"github.com/cfgis/cfgms/pkg/softauthn/tpmkey"
)

const (
	// The headers and routes of the controller's approved-key enrollment
	// (features/controller/api/enroll_key.go). The approved public key on the account
	// replaces a bearer token: nothing here is a secret.
	enrollmentAccountHeaderName    = "X-Enrollment-Account"
	enrollmentCredentialHeaderName = "X-Enrollment-Credential" // #nosec G101 -- HTTP header name, not a credential
	enrollmentCeremonyHeaderName   = "X-Enrollment-Ceremony"

	enrollBeginPath  = "/api/v1/web/passkey/enroll-key/begin"
	enrollFinishPath = "/api/v1/web/passkey/enroll-key/finish"

	// enrollCeremonyNonceBytes is the size of the random nonce one enroll run sends on
	// begin and finish. The controller stores the ceremony under a hash of it, so a
	// third party who holds only the public enrollment request cannot consume it.
	enrollCeremonyNonceBytes = 32

	// maxEnrollResponseBytes bounds a controller response body.
	maxEnrollResponseBytes = 1 << 20

	enrollRequestTimeout = 30 * time.Second
)

// serverErrorCodeRE bounds a controller error code before it is printed.
var serverErrorCodeRE = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

func init() {
	authenticatorCmd.AddCommand(newAuthenticatorEnrollCmd())
}

// newAuthenticatorEnrollCmd builds `cfg authenticator enroll`. It takes no flag: the
// account comes from the record, where `cfg authenticator request` stored it, and the
// authorization is the key an administrator approved, which is public.
func newAuthenticatorEnrollCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "enroll <name>",
		Short: "Enroll a software authenticator as an account's first passkey",
		Long: `Registers the named software authenticator as the first passkey of the account an
administrator approved its public key for. There is no enrollment link or token.

The sequence is:
  1. cfg authenticator request <name> --account <username> --tenant-id <tenant>
                                                             (on the agent host)
  2. an administrator runs cfg account create --enrollment-request-file <file>
     after comparing the key fingerprint
  3. cfg authenticator enroll <name>                          (on the agent host)

The authenticator must already exist (cfg authenticator create), must not be
registered (a registered one is refused before anything is sent), and must have
had a request built (that step stores the account name and tenant in the
record). Before it registers, enroll shows the account and the tenant (or root
scope) the controller reports the approval is for, and refuses to register when
that tenant is not the one the request was built for. The controller registers
it only if the administrator's approval names this authenticator's key and
credential ID, and approved it only for an account in the request's tenant; the
registration also proves the agent holds the private key. On success the stored
record shows registered.

The controller policy may refuse software authenticators (for example HTTP 403); the
record then stays unregistered and the server's code is shown. A root agent account
needs an authenticator created with --key-provider tpm: any other is refused
(TPM_ATTESTATION_REQUIRED or ENROLLMENT_PROOF_REQUIRED) with that remedy.

Examples:
  cfg authenticator enroll agent-1`,
		Args: cobra.ExactArgs(1),
		RunE: runAuthenticatorEnroll,
	}
}

// readBoundedFile reads a regular file of at most max bytes. Errors name the flag
// and never include file content.
func readBoundedFile(flag, path string, max int64) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", flag, err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, fmt.Errorf("%s %s is not a regular file of at most %d bytes", flag, path, max)
	}
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path to their own file
	if err != nil {
		return nil, fmt.Errorf("%s: %w", flag, err)
	}
	return data, nil
}

func runAuthenticatorEnroll(cmd *cobra.Command, args []string) error {
	name := args[0]
	if err := validateAuthenticatorName(name); err != nil {
		return err
	}
	ctx := context.Background()
	store, err := newCredentialStore()
	if err != nil {
		return fmt.Errorf("failed to open credential store: %w", err)
	}
	rec, err := loadAuthenticatorRecord(ctx, store, name)
	if err != nil {
		return err
	}
	if err := enrollByApprovedKey(ctx, cmd.OutOrStdout(), store, rec); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Authenticator %q enrolled and registered with %s as account %s.\n",
		name, rec.Origin, rec.EnrollAccount)
	return nil
}

// enrollByApprovedKey registers rec, in one live ceremony over the public approved-key
// routes, as the first passkey of the account stored in the record (EnrollAccount). It
// refuses a registered record and one with no account. Before the authenticator answers
// the controller's options it prints to out the account and the tenant the controller
// reports, and refuses one that is not the tenant the record's request was built for
// (confirmEnrollScope). On success the record is saved as registered; on any refusal it
// is left unregistered. `cfg authenticator enroll` and `cfg account create
// --enroll-authenticator` both register here.
func enrollByApprovedKey(ctx context.Context, out io.Writer, store *CredentialStore, rec *authenticatorRecord) error {
	if rec.Registered {
		return fmt.Errorf("authenticator %q is already registered with a controller: enroll registers an account's "+
			"first passkey; create a new authenticator to enroll another", rec.Name)
	}
	if rec.EnrollAccount == "" {
		return fmt.Errorf("authenticator %q has no enrollment account: run 'cfg authenticator request %s --account <username> "+
			"--tenant-id <tenant>' and give the request to an administrator to approve before enrolling", rec.Name, rec.Name)
	}
	nonce := make([]byte, enrollCeremonyNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return errors.New("failed to generate the enrollment ceremony nonce")
	}
	client, err := newEnrollClient(rec, rec.EnrollAccount, base64.RawURLEncoding.EncodeToString(nonce))
	if err != nil {
		return err
	}
	if err := registerAuthenticatorWith(ctx, store, rec, true,
		func(ctx context.Context, body []byte) (json.RawMessage, error) {
			options, err := client.begin(ctx, body)
			if err != nil {
				return nil, err
			}
			if err := confirmEnrollScope(out, rec, options); err != nil {
				return nil, err
			}
			return options, nil
		},
		func(ctx context.Context, body []byte) error {
			return client.finish(ctx, rec.Label, body)
		}); err != nil {
		return explainEnrollRefusal(rec, err)
	}
	return nil
}

// enrollBeginScope is the "cfgmsEnrollment" member of the controller's enroll-key begin
// options: the tenant of the account the approval is for, or root scope.
type enrollBeginScope struct {
	TenantID  string `json:"tenant_id"`
	RootScope bool   `json:"root_scope"`
}

// confirmEnrollScope prints the account and the tenant (or root scope) the controller's
// begin options report the approval is for, and refuses when the controller reports no
// usable tenant, or, for a record that knows the tenant its request was built for, a
// different one. This check is the agent's own; the controller's approval check, which
// refused the request for an account in another tenant, is the gate.
func confirmEnrollScope(out io.Writer, rec *authenticatorRecord, options json.RawMessage) error {
	var env struct {
		Scope *enrollBeginScope `json:"cfgmsEnrollment"`
	}
	if err := json.Unmarshal(options, &env); err != nil {
		return errors.New("the controller sent malformed registration options")
	}
	if env.Scope == nil {
		return errors.New("the controller did not report the tenant of the account; nothing was registered")
	}
	reported := softauthn.EnrollmentScope{TenantID: env.Scope.TenantID, RootScope: env.Scope.RootScope}
	if reported.Validate() != nil {
		return errors.New("the controller reported an unusable tenant for the account; nothing was registered")
	}
	_, _ = fmt.Fprintf(out, "Registering authenticator %q as account %s in %s\n",
		rec.Name, rec.EnrollAccount, escapeControl(enrollScopeWhere(reported)))
	if want, known := rec.enrollScope(); known && want != reported {
		return fmt.Errorf("the controller reports account %s in %s, but authenticator %q's enrollment request was made "+
			"for %s; nothing was registered. Ask the administrator to approve the request for an account in %s",
			rec.EnrollAccount, escapeControl(enrollScopeWhere(reported)), rec.Name, enrollScopeWhere(want),
			enrollScopeWhere(want))
	}
	return nil
}

// tpmAttestationRequiredCode is the controller's code for refusing a begin (or a
// finish) because the account requires a TPM-held key and the registration did
// not prove one.
const tpmAttestationRequiredCode = "TPM_ATTESTATION_REQUIRED"

// registerAuthenticator runs one registration ceremony for rec and, only when the
// controller accepts it, marks the record registered with the account's user
// handle. begin sends the begin-registration request (body is nil, or the JSON
// TPM proof for a "tpm" record) and returns the controller's options; finish
// sends the authenticator's response. Both `cfg authenticator enroll` and
// `cfg webauthn register --authenticator` call it.
func registerAuthenticator(ctx context.Context, store *CredentialStore, rec *authenticatorRecord,
	begin func(context.Context, []byte) (json.RawMessage, error),
	finish func(context.Context, []byte) error) error {
	return explainTPMRefusal(rec, registerAuthenticatorWith(ctx, store, rec, false, begin, finish))
}

// registerAuthenticatorWith is registerAuthenticator with the choice of "packed" self
// attestation for the registration. The approved-key route requires it of every
// authenticator that has no TPM attestation; no other route is given it. Controller
// refusals are returned as they are: each caller explains them for its own route
// (explainTPMRefusal, explainEnrollRefusal).
func registerAuthenticatorWith(ctx context.Context, store *CredentialStore, rec *authenticatorRecord, selfAttest bool,
	begin func(context.Context, []byte) (json.RawMessage, error),
	finish func(context.Context, []byte) error) error {

	auth, options, done, err := beginRegistration(ctx, rec, selfAttest, begin)
	if err != nil {
		return err
	}
	defer done()

	var creation protocol.CredentialCreation
	if err := json.Unmarshal(options, &creation); err != nil {
		return errors.New("the controller sent malformed registration options")
	}
	userHandle, err := registrationUserHandle(creation)
	if err != nil {
		return err
	}
	body, err := auth.Register(options)
	if err != nil {
		return fmt.Errorf("authenticator %q refused the registration options: %w", rec.Name, err)
	}
	if err := finish(ctx, body); err != nil {
		return err
	}

	rec.UserHandle = userHandle
	rec.Registered = true
	if err := saveAuthenticatorRecord(ctx, store, rec); err != nil {
		return fmt.Errorf("the controller accepted the registration but the local record was not updated: %w", err)
	}
	return nil
}

// beginRegistration builds the authenticator for one ceremony and fetches the
// controller's options. done releases anything the authenticator needs until
// Register returns (the TPM, for a "tpm" record).
func beginRegistration(ctx context.Context, rec *authenticatorRecord, selfAttest bool,
	begin func(context.Context, []byte) (json.RawMessage, error)) (auth *softauthn.Authenticator, options json.RawMessage, done func(), err error) {

	if rec.Protection == authenticatorProtectionTPM {
		return beginTPMRegistration(ctx, rec, selfAttest, begin)
	}
	signer, err := rec.signer()
	if err != nil {
		return nil, nil, nil, err
	}
	auth, err = rec.authenticatorWithAttestation(signer, nil, selfAttest)
	if err != nil {
		return nil, nil, nil, err
	}
	options, err = begin(ctx, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	return auth, options, func() {}, nil
}

// tpmBeginRequest is the begin body that offers the controller a TPM proof: the
// EK certificate chain and the attestation key's public area. Byte fields are
// base64 in JSON.
type tpmBeginRequest struct {
	TPM tpmBeginProof `json:"tpm"`
}

type tpmBeginProof struct {
	EKCertChain [][]byte `json:"ek_cert_chain"`
	AKPublic    []byte   `json:"ak_public"`
}

// tpmChallenge is the cfgmsTpm member of the controller's options: a credential
// challenge only this TPM's endorsement key can open, for this attestation key.
type tpmChallenge struct {
	CredentialBlob  []byte `json:"credential_blob"`
	EncryptedSecret []byte `json:"encrypted_secret"`
}

// beginTPMRegistration runs the ceremony's TPM half for a "tpm" record: it
// reads the EK certificate and derives the attestation key, calls begin with
// them, and, when the controller answers with a cfgmsTpm challenge, activates
// it and builds an authenticator whose registration is a TPM attestation. A
// controller that sends no challenge gets the usual attestation "none", or "packed"
// self attestation when selfAttest is set.
func beginTPMRegistration(ctx context.Context, rec *authenticatorRecord, selfAttest bool,
	begin func(context.Context, []byte) (json.RawMessage, error)) (*softauthn.Authenticator, json.RawMessage, func(), error) {

	proof, err := openTPMProof(rec)
	if err != nil {
		return nil, nil, nil, err
	}
	t, prep, blobs, signer := proof.tpm, proof.prep, proof.blobs, proof.signer
	done := func() { _ = t.Close() }
	fail := func(err error) (*softauthn.Authenticator, json.RawMessage, func(), error) {
		done()
		return nil, nil, nil, err
	}

	reqBody, err := json.Marshal(tpmBeginRequest{TPM: tpmBeginProof{EKCertChain: prep.EKCertChain, AKPublic: prep.AKPublic}})
	if err != nil {
		return fail(errors.New("failed to encode the TPM proof"))
	}
	options, err := begin(ctx, reqBody)
	if err != nil {
		return fail(err)
	}

	attester, err := tpmAttesterFor(t, prep, blobs, options)
	if err != nil {
		return fail(err)
	}
	auth, err := rec.authenticatorWithAttestation(signer, attester, selfAttest)
	if err != nil {
		return fail(err)
	}
	return auth, options, done, nil
}

// tpmProof is what a "tpm" record's registration needs before it calls begin: the
// open TPM, the EK certificate chain and attestation key it offers, the key blobs and
// the record's signer. The caller closes tpm.
type tpmProof struct {
	tpm    transport.TPMCloser
	prep   *tpmkey.Prepared
	blobs  tpmkey.Blobs
	signer crypto.Signer
}

// openTPMProof loads the record's key blobs and signer, opens the TPM, reads the EK
// certificate chain and derives the attestation key. Nothing is sent. On error the TPM
// is closed again.
func openTPMProof(rec *authenticatorRecord) (*tpmProof, error) {
	blobs, err := rec.tpmBlobs()
	if err != nil {
		return nil, err
	}
	signer, err := rec.signer()
	if err != nil {
		return nil, err
	}
	t, err := openAuthenticatorTPM()
	if err != nil {
		return nil, fmt.Errorf("authenticator %q needs its TPM and it cannot be opened: %w", rec.Name, err)
	}
	prep, err := tpmkey.Prepare(t)
	if err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("authenticator %q cannot offer a TPM proof: %w", rec.Name, err)
	}
	return &tpmProof{tpm: t, prep: prep, blobs: blobs, signer: signer}, nil
}

// checkTPMProofReady runs openTPMProof for a "tpm" record and closes the TPM again, so
// a run can refuse before it changes anything when the registration it would end with
// could not offer its TPM proof. A record of any other protection passes.
func checkTPMProofReady(rec *authenticatorRecord) error {
	if rec.Protection != authenticatorProtectionTPM {
		return nil
	}
	proof, err := openTPMProof(rec)
	if err != nil {
		return err
	}
	_ = proof.tpm.Close()
	return nil
}

// tpmAttesterFor activates the controller's cfgmsTpm challenge in the options and
// returns the Attester that answers it, or nil when the controller sent none.
func tpmAttesterFor(t transport.TPM, prep *tpmkey.Prepared, blobs tpmkey.Blobs, options json.RawMessage) (softauthn.Attester, error) {
	challenge, err := parseTPMChallenge(options)
	if err != nil || challenge == nil {
		return nil, err
	}
	secret, err := tpmkey.Activate(t, prep, challenge.CredentialBlob, challenge.EncryptedSecret)
	if err != nil {
		return nil, fmt.Errorf("the TPM could not activate the controller's challenge: %w", err)
	}
	return tpmkey.NewAttester(t, blobs, secret), nil
}

// parseTPMChallenge returns the cfgmsTpm member of the begin options, or nil when
// the controller sent none. A present but malformed member is an error: the
// registration must not silently fall back to attestation "none".
func parseTPMChallenge(options json.RawMessage) (*tpmChallenge, error) {
	var env struct {
		CfgmsTPM *tpmChallenge `json:"cfgmsTpm"`
	}
	if err := json.Unmarshal(options, &env); err != nil {
		return nil, errors.New("the controller sent malformed registration options")
	}
	if env.CfgmsTPM == nil {
		return nil, nil
	}
	if len(env.CfgmsTPM.CredentialBlob) == 0 || len(env.CfgmsTPM.EncryptedSecret) == 0 {
		return nil, errors.New("the controller's TPM challenge is incomplete")
	}
	return env.CfgmsTPM, nil
}

// explainTPMRefusal turns a TPM_ATTESTATION_REQUIRED refusal into the remedy.
// Other errors pass through unchanged.
func explainTPMRefusal(rec *authenticatorRecord, err error) error {
	if err == nil || !strings.Contains(err.Error(), tpmAttestationRequiredCode) {
		return err
	}
	if rec.Protection == authenticatorProtectionTPM {
		return fmt.Errorf("the controller did not accept the TPM attestation of authenticator %q (%s): %w",
			rec.Name, tpmAttestationRequiredCode, err)
	}
	return fmt.Errorf("this account requires a TPM-held key and authenticator %q is not one: "+
		"create a new authenticator on a host with a TPM using 'cfg authenticator create <name> --url <controller URL> "+
		"--key-provider tpm' and register that instead (%s): %w", rec.Name, tpmAttestationRequiredCode, err)
}

// explainEnrollRefusal is explainTPMRefusal for the approved-key routes, which also
// answer ENROLLMENT_PROOF_REQUIRED at finish when the registration does not carry the
// proof the account needs. The CFGMS client always sends "packed" self attestation
// from a non-TPM key, which is that proof for every account except a root agent
// account, which needs a TPM attestation; begin refuses such an account's non-TPM
// record with TPM_ATTESTATION_REQUIRED. For a non-TPM record either code gets the one
// remedy: a TPM-held authenticator, with its own request approved. A "tpm" record is
// explained as explainTPMRefusal explains it. Other errors pass through unchanged.
func explainEnrollRefusal(rec *authenticatorRecord, err error) error {
	if err == nil {
		return nil
	}
	code := ""
	for _, c := range []string{tpmAttestationRequiredCode, enrollmentProofRequiredCode} {
		if strings.Contains(err.Error(), c) {
			code = c
			break
		}
	}
	if code == "" {
		return err
	}
	if rec.Protection == authenticatorProtectionTPM {
		return fmt.Errorf("the controller did not accept the TPM attestation of authenticator %q (%s): %w",
			rec.Name, code, err)
	}
	return fmt.Errorf("this account requires a TPM-held key, as a root agent account does, and authenticator %q is "+
		"not one: on a host with a TPM, create a new authenticator with 'cfg authenticator create <name> --url "+
		"<controller URL> --key-provider tpm', build its request with 'cfg authenticator request <name> --account %s "+
		"--root-scope', have an administrator approve it and enroll that one instead (%s): %w", rec.Name, rec.EnrollAccount, code, err)
}

// registrationUserHandle returns the account user handle from the begin options.
func registrationUserHandle(creation protocol.CredentialCreation) ([]byte, error) {
	enc, ok := creation.Response.User.ID.(string)
	if !ok {
		return nil, errors.New("the controller's registration options carry no user handle")
	}
	handle, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || len(handle) == 0 {
		return nil, errors.New("the controller's registration options carry an invalid user handle")
	}
	return handle, nil
}

// enrollClient calls the controller's public approved-key enrollment routes. The
// controller URL and trust anchor come from the authenticator record; TLS
// verification is always on.
type enrollClient struct {
	baseURL string
	http    *http.Client
	// headers are the three enrollment headers, the same on begin and finish.
	headers http.Header
}

func newEnrollClient(rec *authenticatorRecord, account, nonce string) (*enrollClient, error) {
	base, err := parseAuthenticatorHTTPSURL("url", rec.ControllerURL)
	if err != nil {
		return nil, fmt.Errorf("authenticator %q: stored controller URL is not usable: %w", rec.Name, err)
	}
	var ca []byte
	if rec.CACertPEM != "" {
		ca = []byte(rec.CACertPEM)
	}
	tlsCfg, err := cert.CreateClientTLSConfig(nil, nil, ca, "", tls.VersionTLS12)
	if err != nil {
		return nil, fmt.Errorf("authenticator %q: stored CA certificate is not usable", rec.Name)
	}
	headers := http.Header{}
	headers.Set(enrollmentAccountHeaderName, account)
	headers.Set(enrollmentCredentialHeaderName, base64.RawURLEncoding.EncodeToString(rec.CredentialID))
	headers.Set(enrollmentCeremonyHeaderName, nonce)
	return &enrollClient{
		baseURL: strings.TrimRight(base.String(), "/"),
		http: &http.Client{
			Timeout:   enrollRequestTimeout,
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
			// Never follow a redirect: the enrollment headers would travel with it.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		headers: headers,
	}, nil
}

// begin starts the registration. body is the optional JSON request body (the TPM
// proof of a "tpm" authenticator); nil sends no body.
func (c *enrollClient) begin(ctx context.Context, body []byte) (json.RawMessage, error) {
	resp, err := c.do(ctx, enrollBeginPath, body)
	if err != nil {
		return nil, err
	}
	if resp.status != http.StatusOK {
		return nil, enrollRefusal("begin", resp)
	}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(resp.body, &envelope); err != nil || len(envelope.Data) == 0 {
		return nil, errors.New("the controller's begin response was not understood")
	}
	return envelope.Data, nil
}

func (c *enrollClient) finish(ctx context.Context, label string, body []byte) error {
	path := enrollFinishPath
	if label != "" {
		path += "?label=" + url.QueryEscape(label)
	}
	resp, err := c.do(ctx, path, body)
	if err != nil {
		return err
	}
	if resp.status != http.StatusCreated {
		return enrollRefusal("finish", resp)
	}
	return nil
}

type enrollResponse struct {
	status int
	body   []byte
}

func (c *enrollClient) do(ctx context.Context, path string, body []byte) (*enrollResponse, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	// #nosec G704 -- the controller URL is the operator's own authenticator record.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, reader)
	if err != nil {
		return nil, errors.New("failed to create the enrollment request")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range c.headers {
		req.Header[k] = v
	}

	resp, err := c.http.Do(req) // #nosec G704 -- see above
	if err != nil {
		return nil, fmt.Errorf("could not reach the controller at %s: %w", c.baseURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxEnrollResponseBytes))
	if err != nil {
		return nil, errors.New("failed to read the controller's response")
	}
	return &enrollResponse{status: resp.StatusCode, body: data}, nil
}

// enrollNotApprovedCode is the controller's one answer when it has no usable approval
// for the account and credential: no approval, an expired or revoked one, an account
// that already holds a passkey, a disabled or unknown account. The routes do not say
// which, so neither does this message.
const enrollNotApprovedCode = "ENROLLMENT_KEY_NOT_APPROVED"

// enrollmentProofRequiredCode is the finish route's code for a registration that does
// not carry the proof of possession the account needs: a TPM attestation for a root
// agent account, "packed" self attestation for any other.
const enrollmentProofRequiredCode = "ENROLLMENT_PROOF_REQUIRED"

// enrollRefusal describes a non-success controller response from its status and
// error code. The record is left untouched by the caller. The server's message is
// quoted and bounded so control characters cannot reach the terminal.
func enrollRefusal(step string, resp *enrollResponse) error {
	var env struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	code := ""
	msg := ""
	if err := json.Unmarshal(resp.body, &env); err == nil {
		if serverErrorCodeRE.MatchString(env.Error.Code) {
			code = env.Error.Code
		}
		msg = env.Error.Message
		if len(msg) > 200 {
			msg = msg[:200]
		}
	}
	out := fmt.Sprintf("the controller refused enrollment at %s (HTTP %d", step, resp.status)
	if code != "" {
		out += " " + code
	}
	out += ")"
	if msg != "" {
		out += ": " + strconv.Quote(msg)
	}
	if code == enrollNotApprovedCode {
		out += "; the controller has no usable approval for this authenticator's key on this account " +
			"(it was never approved, the approval expired or was revoked, or the account already has a passkey): " +
			"ask an administrator to approve a request from 'cfg authenticator request <name> --account <username> " +
			"--tenant-id <tenant>'"
	}
	return errors.New(out + "; the authenticator stays unregistered")
}
