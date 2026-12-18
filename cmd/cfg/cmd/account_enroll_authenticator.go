// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Epic #6825: cfg account create --enroll-authenticator — when the administrator and
// the agent are on the same host, one cfg process creates the agent account with the
// local authenticator's public key approved, sets the account's software-authenticator
// flag, and registers the authenticator.
//
// Nothing secret exists in the flow: the enrollment request is public and built in
// memory, the approval is the public key, and the registration is a live ceremony over
// the public approved-key routes. Nothing is printed beyond the fingerprint and the
// outcome, no file is written (the local authenticator record is updated in the
// credential store, as 'cfg authenticator request' updates it) and no subprocess runs.
//
// Before anything is created, the controller's read-only eligibility route answers
// whether the account could hold a software authenticator and whether this caller may
// set its flag, the account is read to make sure it does not exist yet, and a TPM-held
// key is checked to be able to offer its proof; a run that could not finish is refused
// there and creates nothing. The run only ever creates a new account: POST /accounts is
// an upsert, so an answer other than 201 Created stops it.
//
// The run works only when the agent's authenticator record and the operator's cfg
// session are in the same OS user profile, so that profile still holds the operator's
// session afterwards; on success the command reminds the operator to end it.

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
	"strings"

	"github.com/spf13/cobra"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/softauthn"
)

// accountEnrollAuthenticator is --enroll-authenticator on cfg account create: the name
// of the local software authenticator to register on the new account.
var accountEnrollAuthenticator string

// softwareAuthenticatorEligibilityPath is the controller's pre-check route
// (features/controller/api/handlers_software_authenticator_flag.go).
const softwareAuthenticatorEligibilityPath = "/api/v1/software-authenticator/eligibility"

// apiSoftwareAuthenticatorEligibility mirrors api.SoftwareAuthenticatorEligibilityResponse.
type apiSoftwareAuthenticatorEligibility struct {
	TenantID                     string `json:"tenant_id"`
	RootScope                    bool   `json:"root_scope"`
	SoftwareAuthenticatorAllowed bool   `json:"software_authenticator_allowed"`
	CallerMaySetFlag             bool   `json:"caller_may_set_flag"`
	FlagRefusalCode              string `json:"flag_refusal_code"`
	TPMRequired                  bool   `json:"tpm_required"`
}

// SoftwareAuthenticatorEligibility calls GET /api/v1/software-authenticator/eligibility
// for a tenant, or for root scope. It needs account:list and no tap.
func (c *APIClient) SoftwareAuthenticatorEligibility(ctx context.Context, tenantID string, rootScope bool) (*apiSoftwareAuthenticatorEligibility, error) {
	q := url.Values{}
	if rootScope {
		q.Set("root_scope", "true")
	} else {
		q.Set("tenant_id", tenantID)
	}
	resp, err := c.doRequest(ctx, http.MethodGet, softwareAuthenticatorEligibilityPath+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, eligibilityCallError(resp)
	}
	var result apiSoftwareAuthenticatorEligibility
	if _, err := decodeCrossingData(resp, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// insufficientPermissionsCode is the code requirePermission refuses a caller that does
// not hold the route's permission with.
const insufficientPermissionsCode = "INSUFFICIENT_PERMISSIONS"

// eligibilityCallError explains a pre-check answer other than 200. A caller without
// account:list (a root agent account, for one) is told which permission it lacks; any
// other answer is explained as crossingError explains it, with the crossing remedy for a
// crossing challenge.
func eligibilityCallError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if _, code, _ := parseCrossingBody(body); resp.StatusCode == http.StatusForbidden && code == insufficientPermissionsCode {
		return errors.New("the controller refused the software-authenticator pre-check: this session does not hold " +
			"account:list, the permission the pre-check needs (a root agent account does not hold it). Run the " +
			"command as a root-scope administrator")
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return crossingError(resp, "the controller did not answer the software-authenticator pre-check")
}

// enrollAuthenticatorOptions are the create flags that matter to --enroll-authenticator.
type enrollAuthenticatorOptions struct {
	name             string // --enroll-authenticator
	username         string
	tenantID         string
	rootScope        bool
	permissions      []string
	resetCredentials bool
	hasRequest       bool // --enrollment-request or --enrollment-request-file was given
	asJSON           bool
}

// currentEnrollAuthenticatorOptions reads the create flags.
func currentEnrollAuthenticatorOptions() enrollAuthenticatorOptions {
	return enrollAuthenticatorOptions{
		name:             accountEnrollAuthenticator,
		username:         accountUsername,
		tenantID:         accountTenantID,
		rootScope:        accountRootScope,
		permissions:      accountPermissions,
		resetCredentials: accountResetCredentials,
		hasRequest:       accountEnrollmentRequest != "" || accountEnrollmentRequestFile != "",
		asJSON:           accountJSONOutput,
	}
}

// validate refuses a flag combination before anything is read or sent.
func (o enrollAuthenticatorOptions) validate() error {
	if err := validateEnrollAuthenticatorName(o.name); err != nil {
		return err
	}
	switch {
	case o.hasRequest:
		return errors.New("--enroll-authenticator builds the enrollment request from the local authenticator: " +
			"it cannot be combined with --enrollment-request or --enrollment-request-file")
	case o.resetCredentials:
		return errors.New("--enroll-authenticator creates a new account: it cannot be combined with --reset-credentials; " +
			"to re-approve a key for an existing account use 'cfg authenticator request' and " +
			"'cfg account create --enrollment-request-file <file> --reset-credentials'")
	case o.username == "":
		return errors.New("--username is required with --enroll-authenticator: the account to create for the authenticator")
	case !enrollAccountUsernameRE.MatchString(o.username):
		return errors.New("--username must be an account username: 3-64 characters: alphanumerics, '.', '_', '-', " +
			"starting with an alphanumeric")
	case o.rootScope && o.tenantID != "":
		return errors.New("--root-scope and --tenant-id are mutually exclusive")
	case !o.rootScope && o.tenantID == "":
		return errors.New("--enroll-authenticator needs --tenant-id <tenant> (or --root-scope for a root agent account): " +
			"the software-authenticator policy is decided per tenant")
	}
	return nil
}

// validateEnrollAuthenticatorName refuses an --enroll-authenticator value that is not
// an authenticator name, the empty one included: given explicitly empty, the flag must
// not turn into a plain create.
func validateEnrollAuthenticatorName(name string) error {
	if name == "" {
		return errors.New("--enroll-authenticator needs the name of a local authenticator (made with " +
			"'cfg authenticator create'); to create an account without one, leave the flag out")
	}
	if err := validateAuthenticatorName(name); err != nil {
		return fmt.Errorf("--enroll-authenticator: %w", err)
	}
	return nil
}

// checkSameHostRecord refuses a local authenticator record the run cannot register:
// one already registered, one bound to a controller other than apiURL (the URL this run
// creates the account on), and for a root agent account one whose key is not TPM-held.
func checkSameHostRecord(rec *authenticatorRecord, apiURL string, rootScope bool) error {
	if rec.Registered {
		return fmt.Errorf("authenticator %q is already registered with a controller: --enroll-authenticator registers "+
			"a new authenticator; create one with 'cfg authenticator create <name> --url <controller URL>'", rec.Name)
	}
	bound, err := authenticatorControllerURL(rec, "")
	if err != nil {
		return err
	}
	if calling := strings.TrimRight(apiURL, "/"); calling != bound {
		return fmt.Errorf("authenticator %q is bound to the controller at %s, but this command is calling %s: the account "+
			"must be created on the controller the authenticator registers with", rec.Name, bound,
			logging.SanitizeLogValue(calling))
	}
	if rootScope && rec.Protection != authenticatorProtectionTPM {
		return fmt.Errorf("a root agent account registers only a TPM-held key, and authenticator %q is not one: on a host "+
			"with a TPM create one with 'cfg authenticator create <name> --url <controller URL> --key-provider tpm'", rec.Name)
	}
	return nil
}

// eligibilityRefusal turns the controller's pre-check answer into the refusal the run
// stops with, or nil when every step can be taken. Each message names the step that is
// missing.
func eligibilityRefusal(e *apiSoftwareAuthenticatorEligibility, o enrollAuthenticatorOptions, rec *authenticatorRecord) error {
	if e.RootScope != o.rootScope || (!o.rootScope && e.TenantID != o.tenantID) {
		return errors.New("the controller's software-authenticator pre-check answered for a different scope than the one asked")
	}
	if err := policyRefusal(e, o); err != nil {
		return err
	}
	if !e.CallerMaySetFlag {
		return fmt.Errorf("account %s needs the software-authenticator flag, which only a root-scope administrator holding "+
			"account:set-software-authenticator, at that permission's assurance level, can set, and this session cannot. "+
			"Do it in steps instead: "+
			"'cfg authenticator request %s --account %s %s --output <file>'; 'cfg account create --enrollment-request-file "+
			"<file>'; a root-scope administrator runs 'cfg account software-authenticator %s --enabled=true'; then "+
			"'cfg authenticator enroll %s'", o.username, o.name, o.username, scopeFlag(o), o.username, o.name)
	}
	if e.TPMRequired && rec.Protection != authenticatorProtectionTPM {
		return fmt.Errorf("the controller requires a TPM-held key for this account and authenticator %q is not one", rec.Name)
	}
	return nil
}

// policyRefusal is the controller.cfg half of eligibilityRefusal: the root agent
// setting, the account shape, and the tenant list.
func policyRefusal(e *apiSoftwareAuthenticatorEligibility, o enrollAuthenticatorOptions) error {
	tenant := logging.SanitizeLogValue(o.tenantID)
	switch {
	case e.RootScope && !e.SoftwareAuthenticatorAllowed:
		return errors.New("the controller does not allow software authenticators for root agent accounts: turn on " +
			"webauthn.allow_software_authenticators.root_agent_accounts in controller.cfg and restart the controller")
	case e.FlagRefusalCode != "":
		return flagRefusal(e, tenant)
	case !e.SoftwareAuthenticatorAllowed:
		return fmt.Errorf("the controller does not allow software authenticators in tenant %s: list the tenant in "+
			"webauthn.allow_software_authenticators.tenants in controller.cfg and restart the controller", tenant)
	}
	return nil
}

// softwareAuthenticatorNotAllowedCode is the code the controller refuses the
// software-authenticator flag with for an account shape that can never hold one.
const softwareAuthenticatorNotAllowedCode = "SOFTWARE_AUTHENTICATOR_NOT_ALLOWED"

// flagRefusal explains the code the controller would refuse the flag with. For a
// tenant-scoped account SOFTWARE_AUTHENTICATOR_NOT_ALLOWED means the tenant is the root
// tenant; any other code (or the code for root scope, which policyRefusal explains when
// the root agent setting is off) gets a generic message that carries it.
func flagRefusal(e *apiSoftwareAuthenticatorEligibility, tenant string) error {
	code := escapeControl(e.FlagRefusalCode)
	if !e.RootScope && e.FlagRefusalCode == softwareAuthenticatorNotAllowedCode {
		return fmt.Errorf("the controller refuses a software authenticator for an account in tenant %s (%s): it is the "+
			"root tenant, and an agent account in the root tenant cannot hold one; choose the agent's tenant with --tenant-id",
			tenant, code)
	}
	if e.RootScope {
		return fmt.Errorf("the controller refuses the software-authenticator flag for a root agent account of this shape (%s)", code)
	}
	return fmt.Errorf("the controller refuses the software-authenticator flag for an account in tenant %s (%s)", tenant, code)
}

// scopeFlag is the create flag that names the account's scope, for a printed command.
func scopeFlag(o enrollAuthenticatorOptions) string {
	if o.rootScope {
		return "--root-scope"
	}
	return "--tenant-id " + logging.SanitizeLogValue(o.tenantID)
}

// accountEnrollAuthenticatorOutput is the --json form of a completed run.
type accountEnrollAuthenticatorOutput struct {
	Account       *apiAccountInfo `json:"account"`
	Authenticator string          `json:"authenticator"`
	Fingerprint   string          `json:"fingerprint"`
	FlagSet       bool            `json:"flag_set"`
	Registered    bool            `json:"registered"`
}

// sameHostRun is one prepared --enroll-authenticator run: the local record, the
// enrollment request built from its key, and the client of the controller the account
// is created on. The account name goes into the record only once the account exists.
type sameHostRun struct {
	store  *CredentialStore
	rec    *authenticatorRecord
	client *APIClient
	built  *builtAuthenticatorRequest
}

// sameHostSessionReminder is printed to standard error after a completed run. The
// authenticator record and the operator's cfg session are in the same OS user profile,
// which is the agent's from now on.
const sameHostSessionReminder = "Reminder: the agent runs as this OS user, and this profile still holds your cfg " +
	"session: run 'cfg disconnect' before the agent runs, and leave no admin bundle this user can read (a bundle " +
	"file, or one imported with 'cfg connect --bundle').\n"

// runAccountCreateEnrollAuthenticator is cfg account create --enroll-authenticator.
// Every refusal before the create leaves nothing on the controller; a failure after it
// names the step that failed and the command that finishes or undoes it.
func runAccountCreateEnrollAuthenticator(cmd *cobra.Command) error {
	o := currentEnrollAuthenticatorOptions()
	if err := o.validate(); err != nil {
		return err
	}
	ctx := context.Background()
	run, err := prepareSameHostEnrollment(ctx, o)
	if err != nil {
		return fmt.Errorf("%w; nothing was created", err)
	}
	progress := cmd.OutOrStdout()
	if o.asJSON {
		progress = cmd.ErrOrStderr()
	}
	if err := run.createAndRegister(ctx, o, progress); err != nil {
		return err
	}
	_, _ = fmt.Fprint(cmd.ErrOrStderr(), sameHostSessionReminder)
	if !o.asJSON {
		return nil
	}
	return printSameHostJSON(ctx, cmd.OutOrStdout(), run.client, o, run.built.req.Fingerprint)
}

// prepareSameHostEnrollment loads the local record, resolves the controller client,
// asks the controller's pre-check, makes sure the account does not exist yet, checks a
// TPM-held key can offer its proof and builds the enrollment request, refusing every
// case in which the run could not finish. Nothing is created on the controller and
// nothing is written to the record here.
func prepareSameHostEnrollment(ctx context.Context, o enrollAuthenticatorOptions) (*sameHostRun, error) {
	store, rec, err := loadSameHostRecord(ctx, o.name)
	if err != nil {
		return nil, err
	}
	client, err := getAccountClient()
	if err != nil {
		return nil, err
	}
	if err := checkSameHostRecord(rec, client.BaseURL(), o.rootScope); err != nil {
		return nil, err
	}
	elig, err := client.SoftwareAuthenticatorEligibility(ctx, o.tenantID, o.rootScope)
	if err != nil {
		return nil, err
	}
	if err := eligibilityRefusal(elig, o, rec); err != nil {
		return nil, err
	}
	if err := checkAccountAbsent(ctx, client, o.username); err != nil {
		return nil, err
	}
	if err := checkTPMProofReady(rec); err != nil {
		return nil, err
	}
	built, err := requestForRecord(store, rec, o.username,
		softauthn.EnrollmentScope{TenantID: o.tenantID, RootScope: o.rootScope})
	if err != nil {
		return nil, err
	}
	return &sameHostRun{store: store, rec: rec, client: client, built: built}, nil
}

// checkAccountAbsent refuses an account that already exists: account create is an
// upsert, and with an enrollment request it would approve the key on that account.
func checkAccountAbsent(ctx context.Context, client *APIClient, username string) error {
	_, err := client.AccountGet(ctx, username)
	switch {
	case err == nil:
		return fmt.Errorf("account %s already exists; --enroll-authenticator only creates a new account; for an existing "+
			"agent account use 'cfg authenticator request <name> --account %s --tenant-id <its tenant> --output <file>' and "+
			"'cfg account create --enrollment-request-file <file> --reset-credentials'", username, username)
	case errors.Is(err, errAccountNotFound):
		return nil
	default:
		return fmt.Errorf("could not check that account %s does not exist yet (this needs account:get): %w", username, err)
	}
}

// loadSameHostRecord opens the credential store and loads the authenticator record
// name, naming the command that creates it when there is none.
func loadSameHostRecord(ctx context.Context, name string) (*CredentialStore, *authenticatorRecord, error) {
	store, err := newCredentialStore()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to open credential store: %w", err)
	}
	exists, err := authenticatorExists(ctx, store, name)
	if err != nil {
		return nil, nil, err
	}
	if !exists {
		return nil, nil, fmt.Errorf("%w; create it on this host with 'cfg authenticator create %s --url <controller URL>'",
			notFoundAuthenticator(name), name)
	}
	rec, err := loadAuthenticatorRecord(ctx, store, name)
	if err != nil {
		return nil, nil, err
	}
	return store, rec, nil
}

// createAndRegister creates the account with the request (its own tap), checks the
// approved key is the local one, keeps the account in the local record, sets the flag
// (its own tap) and registers the authenticator, printing a line for each step to
// progress.
func (r *sameHostRun) createAndRegister(ctx context.Context, o enrollAuthenticatorOptions, progress io.Writer) error {
	_, _ = fmt.Fprintf(progress, "Authenticator %q key fingerprint: %s, for account %s in %s\n", r.rec.Name,
		r.built.req.Fingerprint, logging.SanitizeLogValue(o.username), logging.SanitizeLogValue(enrollScopeWhere(r.built.scope)))
	if err := r.createAccount(ctx, o); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(progress, "Account created: %s, with the key approved\n", logging.SanitizeLogValue(o.username))

	if _, err := r.client.AccountSetSoftwareAuthenticator(ctx, o.username, true); err != nil {
		return sameHostStepFailed(o, "setting its software-authenticator flag", err,
			finishRemedy("cfg account software-authenticator "+o.username+" --enabled=true", "cfg authenticator enroll "+o.name))
	}
	_, _ = fmt.Fprintf(progress, "Software-authenticator flag set\n")

	if err := enrollByApprovedKey(ctx, progress, r.store, r.rec); err != nil {
		return sameHostStepFailed(o, "registering the authenticator", err, finishRemedy("cfg authenticator enroll "+o.name))
	}
	_, _ = fmt.Fprintf(progress, "Authenticator %q registered as the first passkey of account %s\n", r.rec.Name, o.username)
	return nil
}

// createAccount sends the create with the enrollment request and accepts only a new
// account with the local key approved; then it keeps the account in the local record.
func (r *sameHostRun) createAccount(ctx context.Context, o enrollAuthenticatorOptions) error {
	result, status, err := r.client.AccountCreateStatus(ctx, &apiAccountCreateRequest{
		Username: o.username, TenantID: o.tenantID, RootScope: o.rootScope, Permissions: o.permissions,
		EnrollmentRequest: r.built.text,
	})
	if err != nil {
		return accountCreateFailed(o, status, err)
	}
	if status != http.StatusCreated {
		return existingAccountUpdated(o, status)
	}
	if err := checkApprovedAccount(r.built.req, result); err != nil {
		return sameHostStepFailed(o, "checking the controller's approval", err, revokeRemedy(o))
	}
	if err := storeAuthenticatorRequest(ctx, r.built, ""); err != nil {
		return sameHostStepFailed(o, "saving the account in the local authenticator record", err,
			finishRemedy("cfg authenticator request "+o.name+" --account "+o.username+" "+scopeFlag(o),
				"cfg account software-authenticator "+o.username+" --enabled=true", "cfg authenticator enroll "+o.name))
	}
	return nil
}

// accountCreateFailed reports a create that returned an error. An HTTP error status is
// the controller's refusal, which creates nothing; with no answer (a transport error or
// a timeout) or an answer that could not be read, the account may or may not exist.
func accountCreateFailed(o enrollAuthenticatorOptions, status int, err error) error {
	// A 4xx is the controller refusing the create. A 5xx can come from a proxy or a
	// controller that failed after writing, so it is treated like no answer.
	if status >= http.StatusBadRequest && status < http.StatusInternalServerError {
		return fmt.Errorf("failed to create account: %w; nothing was created", err)
	}
	return fmt.Errorf("creating account %s did not complete: %w. The account may or may not exist: check with "+
		"'cfg account get %s'. If it exists with authenticator %q's key approved, revoke the approval with "+
		"'cfg account revoke-enrollment-key %s', or finish with 'cfg authenticator request %s --account %s %s', "+
		"'cfg account software-authenticator %s --enabled=true' and 'cfg authenticator enroll %s'",
		o.username, err, o.username, o.name, o.username, o.name, o.username, scopeFlag(o), o.username, o.name)
}

// existingAccountUpdated reports a create the controller answered with a success other
// than 201 Created: the account existed (it appeared after the check before the
// create) and the upsert approved the local key on it. Nothing further is done.
func existingAccountUpdated(o enrollAuthenticatorOptions, status int) error {
	return fmt.Errorf("account %s already existed: the controller updated it (HTTP %d, not 201 Created) and approved "+
		"authenticator %q's key on it. --enroll-authenticator only creates a new account, so the flag was not set and "+
		"the authenticator was not registered. Remove the approval with 'cfg account revoke-enrollment-key %s'",
		o.username, status, o.name, o.username)
}

// sameHostRemedy is what a failure after the create tells the operator to do.
type sameHostRemedy struct {
	keyApproved bool   // the local key is known to be the one approved on the account
	advice      string // what the commands do, before them
	commands    []string
}

// finishRemedy finishes the enrollment with commands, keeping the approval.
func finishRemedy(commands ...string) sameHostRemedy {
	return sameHostRemedy{keyApproved: true, advice: "The approval stays on the account; to finish, run", commands: commands}
}

// revokeRemedy removes whatever the controller approved on the new account.
func revokeRemedy(o enrollAuthenticatorOptions) sameHostRemedy {
	return sameHostRemedy{
		advice:   "The flag was not set and the authenticator was not registered; remove the approval with",
		commands: []string{"cfg account revoke-enrollment-key " + o.username},
	}
}

// sameHostStepFailed reports a step after the account was created that did not
// complete, with the commands that finish the enrollment or undo the approval.
func sameHostStepFailed(o enrollAuthenticatorOptions, step string, err error, remedy sameHostRemedy) error {
	created := "account " + o.username + " was created"
	if remedy.keyApproved {
		created += fmt.Sprintf(" with authenticator %q's key approved", o.name)
	}
	return fmt.Errorf("%s, but %s failed: %w. %s %s", created, step, err, remedy.advice,
		"'"+strings.Join(remedy.commands, "', then '")+"'")
}

// printSameHostJSON prints the completed run as one JSON document, with the account
// read back after the registration so its enrollment state is current.
func printSameHostJSON(ctx context.Context, out io.Writer, client *APIClient, o enrollAuthenticatorOptions, fingerprint string) error {
	acct, err := client.AccountGet(ctx, o.username)
	if err != nil {
		return fmt.Errorf("every step completed, but reading account %s back failed: %w; check it with 'cfg account get %s'",
			o.username, err, o.username)
	}
	return json.NewEncoder(out).Encode(accountEnrollAuthenticatorOutput{
		Account: acct, Authenticator: o.name, Fingerprint: fingerprint, FlagSet: true, Registered: true,
	})
}
