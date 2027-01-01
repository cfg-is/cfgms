// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package cmd implements the CLI commands for cfg
package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var (
	// Token command flags
	tokenTenantID      string
	tokenControllerURL string
	tokenGroup         string
	tokenExpiresIn     string
	tokenJSONOutput    bool

	// API connection flags
	tokenAPIURL      string
	tokenTLSInsecure bool
	tokenServerName  string
)

// tokenCmd represents the token command
var tokenCmd = &cobra.Command{
	Use:   "token",
	Short: "Manage steward registration tokens",
	Long: `Manage registration tokens for steward deployment.

Registration tokens are short API key-style strings that stewards use to
auto-register with the controller. Tokens are perennial (survive multiple
registrations until they expire or are revoked), always time-limited (15 minutes
by default; use --expires for longer) and revocable. There is no no-expiry value.

Use 'cfg token rotate' to atomically replace the active token for a
tenant/group with a fresh one, invalidating the old one immediately.

This command communicates with the controller's REST API to manage tokens and
requires an admin mTLS bundle or an active session (cfg connect). The controller
URL can be provided via flags or environment variables:
  - CFGMS_API_URL: Controller REST API URL (default: http://localhost:9080)
  - CFGMS_ADMIN_BUNDLE: Path to the admin mTLS bundle
  - CFGMS_TLS_INSECURE: Skip TLS verification (development only)

Examples:
  # Create a token that expires in 7 days
  cfg token create --tenant-id=acme-corp --controller-url=controller.acme.com:4433 --expires=7d

  # Rotate the active token for a tenant/group
  cfg token rotate --tenant-id=acme-corp --group=production

  # List all tokens for a tenant
  cfg token list --tenant-id=acme-corp

  # Revoke a token
  cfg token revoke abcdefghijklmnopqrstuvwxyz`,
}

// tokenCreateCmd represents the token create command
var tokenCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a new registration token",
	Long: `Create a new registration token for steward deployment.

The token will be a bare base32-encoded string (e.g., abcdefghijklmnopqrstuvwxyz)
that stewards can use to auto-register with the controller. Tokens are perennial:
they can be used for multiple registrations until they expire or are explicitly
revoked or rotated.

Every token expires. If --expires is omitted or empty, the token lasts 15 minutes.
There is no no-expiry value, so for a fleet rollout that enrolls stewards over
days or weeks, set a longer lifetime explicitly.

Expiration formats (a Go duration or a whole number of days):
  - "30m" = 30 minutes
  - "24h" = 24 hours
  - "7d" = 7 days
  - "30d" = 30 days
  - "" (empty) = default of 15 minutes

Examples:
  # Long-lived token for a fleet rollout
  cfg token create --tenant-id=acme-corp --controller-url=controller.acme.com:4433 --expires=30d

  # 7-day expiring token
  cfg token create --tenant-id=acme-corp --controller-url=controller.acme.com:4433 --expires=7d

  # Token for specific group
  cfg token create --tenant-id=acme-corp --controller-url=controller.acme.com:4433 --group=production`,
	RunE: runTokenCreate,
}

// tokenRotateCmd represents the token rotate command
var tokenRotateCmd = &cobra.Command{
	Use:   "rotate",
	Short: "Rotate the active token for a tenant/group",
	Long: `Atomically replace the active registration token for a tenant/group.

The old token is revoked and a new one is created in a single transaction,
ensuring no window where a device could register with neither token.

Examples:
  # Rotate the token for all groups of a tenant
  cfg token rotate --tenant-id=acme-corp

  # Rotate the token for a specific group
  cfg token rotate --tenant-id=acme-corp --group=production`,
	RunE: runTokenRotate,
}

// tokenListCmd represents the token list command
var tokenListCmd = &cobra.Command{
	Use:   "list",
	Short: "List registration tokens",
	Long: `List registration tokens from the controller.

By default, lists all tokens. Use --tenant-id to filter by tenant.

Examples:
  # List all tokens
  cfg token list

  # List tokens for a specific tenant
  cfg token list --tenant-id=acme-corp`,
	RunE: runTokenList,
}

// tokenRevokeCmd represents the token revoke command
var tokenRevokeCmd = &cobra.Command{
	Use:   "revoke <token>",
	Short: "Revoke a registration token",
	Long: `Revoke a registration token so it can no longer be used.

The token will be marked as revoked but not deleted from storage.
This allows for audit trail of token usage.

Examples:
  cfg token revoke abcdefghijklmnopqrstuvwxyz`,
	Args: cobra.ExactArgs(1),
	RunE: runTokenRevoke,
}

// tokenDeleteCmd represents the token delete command
var tokenDeleteCmd = &cobra.Command{
	Use:   "delete <token>",
	Short: "Delete a registration token",
	Long: `Delete a registration token from storage.

This permanently removes the token. Use 'revoke' instead if you want
to maintain an audit trail.

Examples:
  cfg token delete abcdefghijklmnopqrstuvwxyz`,
	Args: cobra.ExactArgs(1),
	RunE: runTokenDelete,
}

// tokenGetCmd represents the token get command
var tokenGetCmd = &cobra.Command{
	Use:   "get <token>",
	Short: "Get a registration token by value",
	Long: `Retrieve a single registration token by its string value.

Examples:
  cfg token get abcdefghijklmnopqrstuvwxyz
  cfg token get abcdefghijklmnopqrstuvwxyz --json`,
	Args: cobra.ExactArgs(1),
	RunE: runTokenGet,
}

func init() {
	// Global token command flags (for API connection)
	tokenCmd.PersistentFlags().StringVar(&tokenAPIURL, "url", "", "Controller REST API URL (env: CFGMS_API_URL)")
	tokenCmd.PersistentFlags().BoolVar(&tokenTLSInsecure, "tls-insecure", false, "Skip TLS verification (development only, env: CFGMS_TLS_INSECURE)")
	tokenCmd.PersistentFlags().StringVar(&tokenServerName, "server-name", "", "Override TLS server name for certificate verification")

	// Create command flags
	tokenCreateCmd.Flags().StringVar(&tokenTenantID, "tenant-id", "", "Tenant ID (required)")
	tokenCreateCmd.Flags().StringVar(&tokenControllerURL, "controller-url", "", "Controller transport URL for steward connections (required)")
	tokenCreateCmd.Flags().StringVar(&tokenGroup, "group", "", "Optional group identifier")
	tokenCreateCmd.Flags().StringVar(&tokenExpiresIn, "expires", "", "Expiration duration (e.g., 24h, 7d, 30d); default 15 minutes if omitted")
	tokenCreateCmd.Flags().BoolVar(&tokenJSONOutput, "json", false, "Emit JSON output instead of human-readable text")

	_ = tokenCreateCmd.MarkFlagRequired("tenant-id")
	_ = tokenCreateCmd.MarkFlagRequired("controller-url")

	// Rotate command flags
	tokenRotateCmd.Flags().StringVar(&tokenTenantID, "tenant-id", "", "Tenant ID (required)")
	tokenRotateCmd.Flags().StringVar(&tokenGroup, "group", "", "Group to rotate (rotates all active tokens if omitted)")
	tokenRotateCmd.Flags().BoolVar(&tokenJSONOutput, "json", false, "Emit JSON output instead of human-readable text")
	_ = tokenRotateCmd.MarkFlagRequired("tenant-id")

	// List command flags
	tokenListCmd.Flags().StringVar(&tokenTenantID, "tenant-id", "", "Filter by tenant ID (optional)")
	tokenListCmd.Flags().BoolVar(&tokenJSONOutput, "json", false, "Emit JSON output instead of human-readable text")

	// Get command flags
	tokenGetCmd.Flags().BoolVar(&tokenJSONOutput, "json", false, "Emit JSON output instead of human-readable text")

	// Add subcommands
	tokenCmd.AddCommand(tokenCreateCmd)
	tokenCmd.AddCommand(tokenRotateCmd)
	tokenCmd.AddCommand(tokenListCmd)
	tokenCmd.AddCommand(tokenRevokeCmd)
	tokenCmd.AddCommand(tokenDeleteCmd)
	tokenCmd.AddCommand(tokenGetCmd)
}

// getAPIClient creates an API client using an active session or an admin mTLS bundle.
func getAPIClient() (*APIClient, error) {
	// Resolve API URL (without default — bundle ControllerURL fills the gap)
	apiURL := tokenAPIURL
	if apiURL == "" {
		apiURL = os.Getenv("CFGMS_API_URL")
	}

	tlsInsecure := tokenTLSInsecure
	if !tlsInsecure {
		tlsInsecure = os.Getenv("CFGMS_TLS_INSECURE") == "true"
	}
	serverName := tokenServerName

	return requireSessionOrBundleClient(apiURL, tlsInsecure, serverName)
}

// tokenDeploymentExamples follows the token details in the output of `cfg token create`.
// The controller URL of the examples is the REST API, where a steward registers; the
// controller URL of the token is the transport address, so it cannot fill the example.
const tokenDeploymentExamples = `
Deployment Examples:

Store the printed token in a file that root (on Windows: Administrators) owns and that
nobody else can access. Delete the file after install.
Give every install the controller CA certificate (ca.crt) and its SHA-256 fingerprint.

Windows MSI (built by build/windows/build-msi.ps1 with -ControllerURL):
  msiexec /i cfgms-steward-windows-amd64.msi /quiet REGTOKEN_FILE="<path-to-token-file>" CA_CERT_PATH="<path-to-ca.crt>" CA_FINGERPRINT="<sha256-hex>"

Linux/macOS (cfgms-steward-launcher in the same directory as cfgms-steward; on Linux the OS user cfgms exists):
  sudo ./cfgms-steward install --regtoken-file <token-file> --controller-url https://<controller>:9080 --controller-ca <ca.crt> --fingerprint <sha256-hex>

Direct execution (Linux/macOS, in the foreground, not installed as a service):
  sudo CFGMS_HTTP_CA_CERT_PATH=<ca.crt> ./cfgms-steward --regtoken-file <token-file> --controller-url https://<controller>:9080
`

func runTokenCreate(cmd *cobra.Command, args []string) error {
	client, err := getAPIClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	req := &APITokenCreateRequest{
		TenantID:      tokenTenantID,
		ControllerURL: tokenControllerURL,
		Group:         tokenGroup,
		ExpiresIn:     tokenExpiresIn,
	}

	token, err := client.CreateToken(context.Background(), req)
	if err != nil {
		return fmt.Errorf("failed to create token: %w", err)
	}

	if tokenJSONOutput {
		return json.NewEncoder(os.Stdout).Encode(token)
	}

	fmt.Printf("Registration Token: %s\n\n", token.Token)

	fmt.Println("Token Details:")
	fmt.Printf("  Tenant ID:      %s\n", token.TenantID)
	fmt.Printf("  Controller URL: %s\n", token.ControllerURL)
	if token.Group != "" {
		fmt.Printf("  Group:          %s\n", token.Group)
	}
	if token.ExpiresAt != nil {
		fmt.Printf("  Expires:        %s\n", *token.ExpiresAt)
	} else {
		fmt.Printf("  Expires:        Never\n")
	}

	fmt.Print(tokenDeploymentExamples)

	return nil
}

func runTokenRotate(cmd *cobra.Command, args []string) error {
	client, err := getAPIClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	token, err := client.RotateToken(context.Background(), tokenTenantID, tokenGroup)
	if err != nil {
		return fmt.Errorf("failed to rotate token: %w", err)
	}

	if tokenJSONOutput {
		return json.NewEncoder(os.Stdout).Encode(token)
	}

	fmt.Printf("Token rotated successfully.\n\n")
	fmt.Printf("New Registration Token: %s\n\n", token.Token)
	fmt.Println("Token Details:")
	fmt.Printf("  Tenant ID:      %s\n", token.TenantID)
	fmt.Printf("  Controller URL: %s\n", token.ControllerURL)
	if token.Group != "" {
		fmt.Printf("  Group:          %s\n", token.Group)
	}
	if token.ExpiresAt != nil {
		fmt.Printf("  Expires:        %s\n", *token.ExpiresAt)
	} else {
		fmt.Printf("  Expires:        Never\n")
	}

	return nil
}

func runTokenList(cmd *cobra.Command, args []string) error {
	client, err := getAPIClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	resp, err := client.ListTokens(context.Background(), tokenTenantID)
	if err != nil {
		return fmt.Errorf("failed to list tokens: %w", err)
	}

	if tokenJSONOutput {
		return json.NewEncoder(os.Stdout).Encode(resp)
	}

	if resp.Total == 0 {
		fmt.Println("No tokens found.")
		return nil
	}

	fmt.Printf("Found %d token(s):\n\n", resp.Total)

	for _, token := range resp.Tokens {
		fmt.Printf("Token: %s\n", token.Token)
		fmt.Printf("  Tenant ID:      %s\n", token.TenantID)
		fmt.Printf("  Controller URL: %s\n", token.ControllerURL)
		if token.Group != "" {
			fmt.Printf("  Group:          %s\n", token.Group)
		}
		fmt.Printf("  Created:        %s\n", token.CreatedAt)
		if token.ExpiresAt != nil {
			fmt.Printf("  Expires:        %s\n", *token.ExpiresAt)
		} else {
			fmt.Printf("  Expires:        Never\n")
		}
		if token.Revoked {
			fmt.Printf("  Status:         REVOKED")
			if token.RevokedAt != nil {
				fmt.Printf(" (at %s)", *token.RevokedAt)
			}
			fmt.Println()
		} else {
			fmt.Printf("  Status:         Active\n")
		}
		fmt.Println()
	}

	return nil
}

func runTokenRevoke(cmd *cobra.Command, args []string) error {
	tokenStr := args[0]
	client, err := getAPIClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	token, err := client.RevokeToken(context.Background(), tokenStr)
	if err != nil {
		return fmt.Errorf("failed to revoke token: %w", err)
	}

	fmt.Printf("Token revoked successfully: %s\n", token.Token)
	if token.RevokedAt != nil {
		fmt.Printf("  Revoked at: %s\n", *token.RevokedAt)
	}

	return nil
}

func runTokenDelete(cmd *cobra.Command, args []string) error {
	tokenStr := args[0]
	client, err := getAPIClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	if err := client.DeleteToken(context.Background(), tokenStr); err != nil {
		return fmt.Errorf("failed to delete token: %w", err)
	}

	fmt.Printf("Token deleted successfully: %s\n", tokenStr)

	return nil
}

func runTokenGet(cmd *cobra.Command, args []string) error {
	tokenStr := args[0]
	client, err := getAPIClient()
	if err != nil {
		return fmt.Errorf("failed to create API client: %w", err)
	}

	token, err := client.GetToken(context.Background(), tokenStr)
	if err != nil {
		return fmt.Errorf("failed to get token %s: %w", tokenStr, err)
	}

	if tokenJSONOutput {
		return json.NewEncoder(os.Stdout).Encode(token)
	}

	fmt.Printf("Token: %s\n", token.Token)
	fmt.Printf("  Tenant ID:      %s\n", token.TenantID)
	fmt.Printf("  Controller URL: %s\n", token.ControllerURL)
	if token.Group != "" {
		fmt.Printf("  Group:          %s\n", token.Group)
	}
	fmt.Printf("  Created:        %s\n", token.CreatedAt)
	if token.ExpiresAt != nil {
		fmt.Printf("  Expires:        %s\n", *token.ExpiresAt)
	} else {
		fmt.Printf("  Expires:        Never\n")
	}
	if token.Revoked {
		fmt.Printf("  Status:         REVOKED")
		if token.RevokedAt != nil {
			fmt.Printf(" (at %s)", *token.RevokedAt)
		}
		fmt.Println()
	} else {
		fmt.Printf("  Status:         Active\n")
	}
	fmt.Println()

	return nil
}
