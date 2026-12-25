// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// Sentences a person reads before the tap and in the result of a publish. The web publish
// form shows the same words, so a change here is a change there.
const (
	scriptPublishLibraryText     = "This version goes into the script library of your own tenant."
	scriptPublishPermissionsText = "This version gets the script basic set only. API permissions are set per version and are not copied from an earlier version."
	scriptPublishUnsignedText    = "This version has no signature. A steward that is not locked refuses to run it."
	scriptPublishSignedText      = "The controller checks the signature against the key you gave. It does not check that your stewards trust that key."
)

// scriptPublishMaxFileBytes is the largest file cfg reads for a publish: the controller's
// limit on the content of a version (maxPublishContentBytes, features/modules/stdlib/script).
const scriptPublishMaxFileBytes = 1 << 20

// scriptPublishAlgorithms are the signature algorithms the publish route and the stewards
// accept, fewer than 'cfg script sign' can write.
var scriptPublishAlgorithms = []string{"rsa-sha256", "rsa-sha512", "ecdsa-sha256", "ecdsa-sha384"}

// scriptPublishFlags holds the flag values of cfg script publish.
type scriptPublishFlags struct {
	id, version, shell                  string
	platforms                           []string
	name, description, author, category string
	tags                                []string
	timeout                             time.Duration
	idempotent                          bool
	parameters                          []string
	parametersFile                      string
	signature, publicKey, algorithm     string
}

var scriptPublishOpts scriptPublishFlags

// scriptPublishResult is the data of POST /api/v1/scripts/{id}/versions.
type scriptPublishResult struct {
	ScriptID     string `json:"script_id"`
	Version      string `json:"version"`
	ContentHash  string `json:"content_hash"`
	ApprovalHash string `json:"approval_hash"`
	Created      bool   `json:"created"`
}

func init() {
	f := scriptPublishCmd.Flags()
	f.StringVar(&scriptLibURL, "url", "", "Controller API URL")
	f.BoolVar(&scriptLibTLSInsecure, "tls-insecure", false, "Skip TLS verification (env: CFGMS_TLS_INSECURE)")
	f.StringVar(&scriptLibServerName, "server-name", "", "Override TLS server name for certificate verification")

	o := &scriptPublishOpts
	f.StringVar(&o.id, "id", "", "Script id: letters, digits, '-' and '_' (required)")
	f.StringVar(&o.version, "version", "", "Version to publish: MAJOR.MINOR.PATCH with an optional -prerelease (required)")
	f.StringVar(&o.shell, "shell", "", "Shell that runs the script: bash, sh, zsh, powershell, pwsh, cmd, python or python3 (required)")
	f.StringSliceVar(&o.platforms, "platform", nil, "Platform the script runs on: windows, linux or darwin (required, repeatable or comma-separated)")
	f.StringVar(&o.name, "name", "", "Display name (default: the id)")
	f.StringVar(&o.description, "description", "", "Description")
	f.StringVar(&o.author, "author", "", "Author")
	f.StringVar(&o.category, "category", "", "Category")
	f.StringSliceVar(&o.tags, "tags", nil, "Tags (repeatable or comma-separated)")
	f.DurationVar(&o.timeout, "timeout", 0, "Execution timeout, for example 10m (default: the system default)")
	f.BoolVar(&o.idempotent, "idempotent", false, "Mark the script as safe to run more than once")
	f.StringArrayVar(&o.parameters, "parameter", nil, "One parameter as a JSON object (repeatable)")
	f.StringVar(&o.parametersFile, "parameters-file", "", "File with every parameter as one JSON array of objects")
	f.StringVar(&o.signature, "signature", "", "Detached signature file written by 'cfg script sign' (raw DER bytes)")
	f.StringVar(&o.publicKey, "public-key", "", "PEM public key or certificate that verifies --signature")
	f.StringVar(&o.algorithm, "algorithm", scriptPublishAlgorithms[0], "Signature algorithm: "+strings.Join(scriptPublishAlgorithms, ", "))
	for _, name := range []string{"id", "version", "shell", "platform"} {
		_ = scriptPublishCmd.MarkFlagRequired(name)
	}
	scriptPublishCmd.MarkFlagsMutuallyExclusive("parameter", "parameters-file")
	scriptCmd.AddCommand(scriptPublishCmd)
}

// scriptPublication is one publish ready to send: the request and the exact body bytes the
// tap is bound to.
type scriptPublication struct {
	file  string
	input scriptmodule.PublishInput
	body  []byte
}

var scriptPublishCmd = &cobra.Command{
	Use:   "publish <file> --id <id> --version <version> --shell <shell> --platform <platform>",
	Short: "Publish a script version into your tenant's library",
	Long: `Publish a file as one immutable version of a script in the script library of your
own tenant (POST /api/v1/scripts/{id}/versions). Needs script:publish and one tap.

Before the tap, cfg prints what you confirm: the script, its version, shell,
platforms and parameters, the content size, whether it is signed, and the SHA-256
of the request body. The confirmation page in the browser shows the first 16
characters of that SHA-256, and all of it when you point at them. The content and
the signature are never printed. The file is stored byte for byte; it must be valid
UTF-8 and at most 1 MiB.

A stored version never changes. The same publish again, with the same files, leaves
the stored version as it is and exits 0; your publish of it is still recorded. Other
content, metadata or another signature under a stored version is refused, so
publish it under a new version.

What the version still needs before it runs:
  - A steward that is not locked runs a library script only with a detached
    signature from a key it trusts. Sign the file with 'cfg script sign' and give
    --signature, --public-key and --algorithm. The controller checks the signature
    against that key, as cfg does before it sends anything; neither checks that your
    stewards trust the key. A
    PowerShell file signed only with Authenticode, as 'cfg script sign' does on
    Windows, counts as unsigned here.
  - A script that calls the API needs its permissions set on each version, with
    'cfg script permissions set'.
  - 'cfg steward run-script' runs a version that a person's account published. A
    publish with an admin certificate that is bound to no account stores the
    version but does not count as a person's publish.

A parameter is a JSON object with name and type, and optionally required,
description, default, allowed_values and dna_path. Use --parameters-file with a
JSON array where the shell makes quotes hard to pass (Windows PowerShell 5.1).

--output json prints the controller's answer as JSON on stdout and the text of the
result on stderr. What you confirm goes to stderr in every case.

Examples:
  cfg script publish cleanup.sh --id disk-cleanup --version 1.2.0 --shell bash --platform linux,darwin

  # With a parameter
  cfg script publish cleanup.sh --id disk-cleanup --version 1.3.0 --shell bash --platform linux \
    --parameter '{"name":"level","type":"string","default":"low","allowed_values":["low","high"]}'

  # Signed
  cfg script sign cleanup.sh --key signing-key.pem --algorithm ecdsa-sha256
  cfg script publish cleanup.sh --id disk-cleanup --version 1.4.0 --shell bash --platform linux \
    --signature cleanup.sh.sig --public-key signing-key.pub --algorithm ecdsa-sha256`,
	Args: cobra.ExactArgs(1),
	RunE: runScriptPublish,
}

func runScriptPublish(cmd *cobra.Command, args []string) error {
	if err := checkScriptRef("--id", scriptPublishOpts.id, "--version", scriptPublishOpts.version); err != nil {
		return err
	}
	pub, err := newScriptPublication(args[0], &scriptPublishOpts, cmd.Flags().Changed)
	if err != nil {
		return fmt.Errorf("%w; nothing was sent", err)
	}
	client, err := getScriptLibClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}
	if _, err := io.WriteString(cmd.ErrOrStderr(), pub.confirmation()); err != nil {
		return errors.New("what the tap confirms could not be shown; nothing was sent")
	}
	result, err := pub.send(client)
	if err != nil {
		return err
	}
	text := cmd.OutOrStdout()
	if automationJSON() {
		text = cmd.ErrOrStderr()
		data, err := json.Marshal(result)
		if err != nil {
			return fmt.Errorf("the version was published, but the result could not be encoded: %w", err)
		}
		if err := printAutomationJSON(cmd, data); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(text, pub.report(result)); err != nil {
		return fmt.Errorf("the version was published, but the result could not be written: %w", err)
	}
	return nil
}

// send publishes p and returns the controller's answer, its text escaped for a terminal.
// The client answers the presence challenge with one tap.
func (p *scriptPublication) send(client *APIClient) (scriptPublishResult, error) {
	meta := p.input.Metadata
	var result scriptPublishResult
	// A RawMessage of json.Marshal output is sent as these exact bytes, so the digest a
	// person confirmed is the digest the tap is bound to.
	data, err := envelopeCall(client, http.MethodPost, scriptVersionsPath(meta.ID), json.RawMessage(p.body), scriptPublishRefusal)
	if err != nil {
		return result, fmt.Errorf("failed to publish script %s version %s: %w", escapeControl(meta.ID), escapeControl(meta.Version), err)
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return result, fmt.Errorf("the controller accepted the publish, but its answer cannot be read: %w", err)
	}
	if result.ScriptID != meta.ID || result.Version != meta.Version {
		return result, fmt.Errorf("the controller answered for script %s version %s, not %s %s",
			escapeControl(result.ScriptID), escapeControl(result.Version), escapeControl(meta.ID), escapeControl(meta.Version))
	}
	result.ContentHash, result.ApprovalHash = escapeControl(result.ContentHash), escapeControl(result.ApprovalHash)
	return result, nil
}

// newScriptPublication reads the files and flags of a publish. changed reports whether a
// flag was given, so a signature or parameters file given empty (an unset shell variable)
// is refused and never left out of the version silently.
func newScriptPublication(file string, o *scriptPublishFlags, changed func(string) bool) (*scriptPublication, error) {
	content, err := readScriptPublishText("script file", file)
	if err != nil {
		return nil, err
	}
	params, err := scriptPublishParameters(o, changed)
	if err != nil {
		return nil, err
	}
	signature, err := scriptPublishSignature(content, o, changed)
	if err != nil {
		return nil, err
	}
	in := scriptmodule.PublishInput{
		Metadata: scriptmodule.PublishMetadata{
			ID: o.id, Name: o.name, Description: o.description, Version: o.version, Author: o.author,
			Tags: o.tags, Category: o.category, Platform: o.platforms, Shell: scriptmodule.ShellType(o.shell),
			Parameters: params, Idempotent: o.idempotent,
		},
		Content:   content,
		Signature: signature,
	}
	if in.Metadata.Name == "" {
		in.Metadata.Name = o.id
	}
	if changed("timeout") {
		in.Metadata.Timeout = o.timeout.String()
	}
	body, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("failed to encode the request: %w", err)
	}
	return &scriptPublication{file: file, input: in, body: body}, nil
}

// readScriptPublishFile reads a file of at most scriptPublishMaxFileBytes. what names it in
// the message.
func readScriptPublishFile(what, path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator names the file to publish
	if err != nil {
		return nil, fmt.Errorf("cannot read the %s: %w", what, err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, scriptPublishMaxFileBytes+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("cannot read the %s: %w", what, err)
	case len(data) == 0:
		return nil, fmt.Errorf("the %s %q is empty", what, path)
	case len(data) > scriptPublishMaxFileBytes:
		return nil, fmt.Errorf("the %s %q is larger than 1 MiB (%d bytes)", what, path, scriptPublishMaxFileBytes)
	}
	return data, nil
}

// readScriptPublishText is readScriptPublishFile for a file sent as a JSON string: encoding
// text that is not UTF-8 would replace bytes silently, so it is refused.
func readScriptPublishText(what, path string) (string, error) {
	data, err := readScriptPublishFile(what, path)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(data) {
		return "", fmt.Errorf("the %s %q is not valid UTF-8; save it as UTF-8", what, path)
	}
	return string(data), nil
}

// scriptPublishSignature is the detached signature of the publish, nil when none is given.
func scriptPublishSignature(content string, o *scriptPublishFlags, changed func(string) bool) (*scriptmodule.PublishSignature, error) {
	if !slices.Contains(scriptPublishAlgorithms, o.algorithm) {
		return nil, fmt.Errorf("--algorithm %q is not accepted for a library script: use %s", o.algorithm, strings.Join(scriptPublishAlgorithms, ", "))
	}
	if !changed("signature") && !changed("public-key") {
		if changed("algorithm") {
			return nil, errors.New("--algorithm is given without --signature and --public-key")
		}
		return nil, nil
	}
	if o.signature == "" || o.publicKey == "" {
		return nil, errors.New("--signature and --public-key go together: give a file for both, or leave both out")
	}
	return readScriptPublishSignature(content, o)
}

// readScriptPublishSignature reads the signature and the public key and checks one against
// the other over the content. Only bytes that verify as a signature and the one public key
// block are sent, so a mixed-up path never sends a private key to the controller.
func readScriptPublishSignature(content string, o *scriptPublishFlags) (*scriptmodule.PublishSignature, error) {
	sig, err := readScriptPublishFile("signature file", o.signature)
	if err != nil {
		return nil, err
	}
	keyText, err := readScriptPublishFile("public key file", o.publicKey)
	if err != nil {
		return nil, err
	}
	key, block, err := parsePublicKeyPEM(o.publicKey, keyText)
	if err != nil {
		return nil, fmt.Errorf("--public-key must name a PEM public key or certificate: %w", err)
	}
	digest, err := hashContent([]byte(content), o.algorithm)
	if err != nil {
		return nil, err
	}
	if err := verifySigBytes(digest, sig, key, o.algorithm); err != nil {
		return nil, fmt.Errorf("the signature does not verify over the script file with this public key and --algorithm %s: %w", o.algorithm, err)
	}
	return &scriptmodule.PublishSignature{
		Algorithm: o.algorithm, Signature: base64.StdEncoding.EncodeToString(sig),
		PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes})),
	}, nil
}

// scriptPublishParameters reads --parameter or --parameters-file. A field the route does
// not know is refused here, before the tap.
func scriptPublishParameters(o *scriptPublishFlags, changed func(string) bool) ([]scriptmodule.ScriptParameter, error) {
	if changed("parameters-file") {
		text, err := readScriptPublishText("parameters file", o.parametersFile)
		if err != nil {
			return nil, err
		}
		// Windows PowerShell 5.1 writes a byte order mark with -Encoding utf8; JSON has none.
		text = strings.TrimPrefix(text, "\ufeff")
		var params []scriptmodule.ScriptParameter
		if err := decodeStrictJSON(text, &params); err != nil {
			return nil, fmt.Errorf("--parameters-file must hold one JSON array of parameter objects: %w", err)
		}
		if params == nil {
			return nil, errors.New("--parameters-file must hold one JSON array of parameter objects, not null")
		}
		return params, nil
	}
	params := make([]scriptmodule.ScriptParameter, len(o.parameters))
	for i, text := range o.parameters {
		if err := decodeStrictJSON(text, &params[i]); err != nil {
			return nil, fmt.Errorf(`--parameter %d must be one JSON object such as {"name":"level","type":"string"}: %w`, i+1, err)
		}
	}
	return params, nil
}

// decodeStrictJSON decodes text, one JSON value with no unknown field and nothing after it,
// into out. Numbers keep the digits as written.
func decodeStrictJSON(text string, out any) error {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after the JSON value")
	}
	return nil
}

// scriptVersionsPath is the publish route of a script. Callers pass only an id that passed
// checkScriptID.
func scriptVersionsPath(id string) string {
	return strings.TrimSuffix(scriptVersionPath(id, "", ""), "/")
}

// scriptPublishRefusal renders a refused publish. The two codes that leave the publish
// unfinished say how to finish it.
func scriptPublishRefusal(resp *http.Response) error {
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxWorkflowResponseBytes))
	if err != nil {
		return fmt.Errorf("API error (status %d)", resp.StatusCode)
	}
	refusal := withProofRefusal(resp, body, apiErrorText(resp, body))
	switch apiErrorCodeFrom(bytes.NewReader(body)) {
	case "PUBLISH_INCOMPLETE", "PUBLISH_OUTCOME_UNKNOWN":
		return fmt.Errorf("%w\nRun the same command again with the same files: it finishes the publish and never stores the version twice", refusal)
	}
	return refusal
}

// confirmation is what a person confirms with the tap. It never holds the content or the
// signature.
func (p *scriptPublication) confirmation() string {
	m := p.input.Metadata
	var b strings.Builder
	line := func(label, value string) {
		if value != "" {
			fmt.Fprintf(&b, "  %-14s%s\n", label+":", escapeControl(value))
		}
	}
	b.WriteString("Publish this script version:\n")
	line("File", p.file)
	line("Script id", m.ID)
	line("Version", m.Version)
	line("Name", m.Name)
	line("Description", m.Description)
	line("Author", m.Author)
	line("Category", m.Category)
	line("Tags", strings.Join(m.Tags, ", "))
	line("Shell", string(m.Shell))
	line("Platforms", strings.Join(m.Platform, ", "))
	line("Timeout", m.Timeout)
	if m.Idempotent {
		line("Idempotent", "yes")
	}
	if len(m.Parameters) == 0 {
		line("Parameters", "none")
	} else {
		b.WriteString("  Parameters:\n")
		for _, param := range m.Parameters {
			fmt.Fprintf(&b, "    %s\n", escapeControl(describeScriptParameter(param)))
		}
	}
	line("Content size", fmt.Sprintf("%d bytes", len(p.input.Content)))
	if sig := p.input.Signature; sig != nil {
		line("Signed", "yes, "+sig.Algorithm)
	} else {
		line("Signed", "no")
	}
	line("Request body", "sha256:"+sha256Hex(p.body))
	b.WriteString(scriptPublishLibraryText + "\n")
	p.writePermissionsText(&b)
	b.WriteString(p.signatureText() + "\n")
	return b.String()
}

// report is the result of a publish the controller completed, as send returned it.
func (p *scriptPublication) report(r scriptPublishResult) string {
	id, version := escapeControl(r.ScriptID), escapeControl(r.Version)
	var b strings.Builder
	if r.Created {
		fmt.Fprintf(&b, "Published script %s version %s.\n", id, version)
	} else {
		fmt.Fprintf(&b, "Script %s version %s was already published. Nothing changed.\n", id, version)
	}
	fmt.Fprintf(&b, "  Content hash:  %s\n  Approval hash: %s\n", r.ContentHash, r.ApprovalHash)
	b.WriteString(scriptPublishLibraryText + "\n")
	p.writePermissionsText(&b)
	if !r.Created {
		fmt.Fprintf(&b, "API permissions already set on this stored version still apply. See them with: cfg script permissions show %s --version %s\n", id, version)
	}
	b.WriteString(p.signatureText() + "\n")
	return b.String()
}

func (p *scriptPublication) writePermissionsText(b *strings.Builder) {
	m := p.input.Metadata
	fmt.Fprintf(b, "%s\nSet them with: cfg script permissions set %s --version %s\n",
		scriptPublishPermissionsText, escapeControl(m.ID), escapeControl(m.Version))
}

func (p *scriptPublication) signatureText() string {
	if p.input.Signature == nil {
		return scriptPublishUnsignedText
	}
	return scriptPublishSignedText
}

// describeScriptParameter is one parameter with every field that is set. Free text is
// quoted, the name and the text in a default too, so no value reads as another field.
func describeScriptParameter(p scriptmodule.ScriptParameter) string {
	need := "optional"
	if p.Required {
		need = "required"
	}
	parts := []string{fmt.Sprintf("type %q", p.Type), need}
	if p.Default != nil {
		parts = append(parts, "default "+describeParameterDefault(p.Default))
	}
	if len(p.AllowedValues) > 0 {
		parts = append(parts, fmt.Sprintf("allowed values %q", p.AllowedValues))
	}
	if p.DNAPath != "" {
		parts = append(parts, fmt.Sprintf("from DNA %q", p.DNAPath))
	}
	if p.Description != "" {
		parts = append(parts, fmt.Sprintf("description %q", p.Description))
	}
	return fmt.Sprintf("%q (%s)", p.Name, strings.Join(parts, ", "))
}

// describeParameterDefault is a default as one value: a string quoted, everything else as
// JSON, which quotes the text inside an array or object.
func describeParameterDefault(value any) string {
	if text, ok := value.(string); ok {
		return strconv.Quote(text)
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // a person reads this: "a<b>&c", not "a\u003cb\u003e\u0026c"
	if err := enc.Encode(value); err != nil {
		return strconv.Quote(fmt.Sprint(value))
	}
	return strings.TrimSuffix(b.String(), "\n")
}
