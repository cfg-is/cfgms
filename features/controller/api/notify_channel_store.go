// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// Notify channels are the destinations a tenant has registered for the notify
// steps of restricted (grant-started) workflow runs (ADR-036 section 3). The
// record lives in the config store, one namespace of its own, one entry per
// channel under the tenant that owns it. Nothing is cached: every call reads the
// store, so a deletion is seen by every controller node on its next call.
//
// The full URL is never stored. Webhook URLs often carry a token, so the record
// keeps the SHA-256 of the exact URL string (for matching) and the scheme and
// host (for display). Matching is exact-string: the URL a notify step names must
// be byte-identical to the URL that was registered.

const (
	notifyChannelConfigNamespace = "notify-channels"
	notifyChannelMaxURLLen       = 2048
	notifyChannelMaxNameLen      = 128
	// notifyChannelMaxPerTenant bounds the channels one tenant can register.
	notifyChannelMaxPerTenant = 50
)

var (
	// ErrNotifyChannelNotFound is returned for an unknown channel id.
	ErrNotifyChannelNotFound = errors.New("notify channel not found")
	// ErrInvalidNotifyChannel is returned by Create for a request that fails validation.
	ErrInvalidNotifyChannel = errors.New("invalid notify channel request")
	// ErrNotifyChannelConflict is returned by Create when the tenant already has a
	// channel with the same URL or the same name.
	ErrNotifyChannelConflict = errors.New("notify channel already registered")
	// ErrNotifyChannelLimit is returned by Create when the tenant is at its cap.
	ErrNotifyChannelLimit = errors.New("notify channel limit reached")
)

var errNotifyChannelKeyMismatch = errors.New("notify channel record does not match its storage key")

// NotifyChannel is the record of a registered channel. It never holds the URL.
type NotifyChannel struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Name      string    `json:"name"`
	URLHash   string    `json:"url_hash"`
	Display   string    `json:"display"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// NotifyChannelView is a channel as the API and cfg show it. It leaves out the URL
// hash: a hash of a low-entropy URL could be confirmed or brute-forced offline by
// anyone who can read the list. The hash stays in the stored record.
type NotifyChannelView struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Name      string    `json:"name"`
	Display   string    `json:"display"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// View returns the response form of the channel.
func (c *NotifyChannel) View() NotifyChannelView {
	return NotifyChannelView{ID: c.ID, TenantID: c.TenantID, Name: c.Name, Display: c.Display, CreatedBy: c.CreatedBy, CreatedAt: c.CreatedAt}
}

// NotifyChannelStore registers, lists, removes and resolves notify channels.
type NotifyChannelStore struct {
	configs cfgconfig.ConfigStore
	now     func() time.Time
	logger  logging.Logger
	// createMu serializes Create inside this store instance, so the name and URL
	// uniqueness checks and the per-tenant cap hold between concurrent creates on one
	// node. Nothing coordinates two controller nodes: they can each pass the checks.
	createMu sync.Mutex
}

// NewNotifyChannelStore returns a store over the given durable config store.
func NewNotifyChannelStore(configs cfgconfig.ConfigStore) (*NotifyChannelStore, error) {
	if configs == nil {
		return nil, errors.New("notify channel store requires a config store")
	}
	return &NotifyChannelStore{
		configs: configs, now: func() time.Time { return time.Now().UTC() },
		logger: logging.ForModule("notify-channel-store"),
	}, nil
}

func notifyChannelKey(tenantID, id string) *cfgconfig.ConfigKey {
	return &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: notifyChannelConfigNamespace, Name: id}
}

// hashNotifyURL is the hex SHA-256 of the exact URL string.
func hashNotifyURL(rawURL string) string {
	sum := sha256.Sum256([]byte(rawURL))
	return hex.EncodeToString(sum[:])
}

// validateNotifyChannel checks a registration and returns the display form of the
// URL (scheme and host only). The error text never repeats the URL.
func validateNotifyChannel(name, rawURL string) (string, error) {
	if err := validateNotifyChannelName(name); err != nil {
		return "", err
	}
	return validateNotifyChannelURL(rawURL)
}

func validateNotifyChannelName(name string) error {
	switch {
	case strings.TrimSpace(name) == "":
		return fmt.Errorf("%w: name is required", ErrInvalidNotifyChannel)
	case len(name) > notifyChannelMaxNameLen:
		return fmt.Errorf("%w: name is longer than %d bytes", ErrInvalidNotifyChannel, notifyChannelMaxNameLen)
	case strings.IndexFunc(name, isHiddenNameRune) >= 0:
		return fmt.Errorf("%w: name must not contain control or formatting characters", ErrInvalidNotifyChannel)
	}
	return nil
}

// isUnsafeURLRune reports a character a channel URL must not carry in the clear: a
// quote or backslash (Go's %q escapes them, so error text could no longer be matched
// against the URL), a space or control character, and anything outside ASCII. Such a
// character can be percent-encoded.
func isUnsafeURLRune(r rune) bool {
	return r == '"' || r == '\\' || r <= ' ' || r >= 0x7f
}

// isHiddenNameRune reports a control character or a Unicode format character (the
// bidirectional overrides and zero-width characters among them), which would let a
// name read differently in a terminal or a table than it is.
func isHiddenNameRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
}

func validateNotifyChannelURL(rawURL string) (string, error) {
	switch {
	case rawURL == "":
		return "", fmt.Errorf("%w: url is required", ErrInvalidNotifyChannel)
	case len(rawURL) > notifyChannelMaxURLLen:
		return "", fmt.Errorf("%w: url is longer than %d bytes", ErrInvalidNotifyChannel, notifyChannelMaxURLLen)
	case strings.Contains(rawURL, "{{"):
		return "", fmt.Errorf("%w: url must not contain a template", ErrInvalidNotifyChannel)
	case strings.IndexFunc(rawURL, isUnsafeURLRune) >= 0:
		return "", fmt.Errorf("%w: url must not contain a quote, a backslash, a space, a control character or a non-ASCII character; percent-encode it", ErrInvalidNotifyChannel)
	}
	u, err := url.Parse(rawURL)
	switch {
	case err != nil:
		return "", fmt.Errorf("%w: url is not valid", ErrInvalidNotifyChannel)
	case u.Scheme != "https":
		return "", fmt.Errorf("%w: url scheme must be https", ErrInvalidNotifyChannel)
	case u.Hostname() == "":
		return "", fmt.Errorf("%w: url needs a host", ErrInvalidNotifyChannel)
	case u.User != nil:
		return "", fmt.Errorf("%w: url must not carry user information", ErrInvalidNotifyChannel)
	}
	return u.Scheme + "://" + u.Host, nil
}

// Create registers a channel for tenantID. The same URL twice in one tenant, the
// same name twice in one tenant and more than notifyChannelMaxPerTenant channels
// are refused (within this store instance; see createMu).
func (s *NotifyChannelStore) Create(ctx context.Context, tenantID, name, rawURL, createdBy string) (*NotifyChannel, error) {
	return s.CreateWith(ctx, tenantID, name, rawURL, createdBy, nil)
}

// CreateWith is Create with a hook that runs after the request has been validated
// and the record built (id included) and before anything is written. An error from
// the hook is returned as it is and nothing is written, so a caller can make the
// audit event of the change a precondition of it.
func (s *NotifyChannelStore) CreateWith(ctx context.Context, tenantID, name, rawURL, createdBy string, beforeWrite func(*NotifyChannel) error) (*NotifyChannel, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, fmt.Errorf("%w: tenant is required", ErrInvalidNotifyChannel)
	}
	display, err := validateNotifyChannel(name, rawURL)
	if err != nil {
		return nil, err
	}
	s.createMu.Lock()
	defer s.createMu.Unlock()
	existing, err := s.listTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	hash := hashNotifyURL(rawURL)
	if err := checkNotifyChannelRoom(existing, name, hash); err != nil {
		return nil, err
	}
	id, err := randomToken(automationGrantIDBytes, hex.EncodeToString)
	if err != nil {
		return nil, err
	}
	ch := &NotifyChannel{
		ID: id, TenantID: tenantID, Name: name, URLHash: hash, Display: display,
		CreatedBy: createdBy, CreatedAt: s.now().UTC(),
	}
	if beforeWrite != nil {
		if err := beforeWrite(ch); err != nil {
			return nil, err
		}
	}
	if err := s.writeChannel(ctx, ch); err != nil {
		return nil, err
	}
	return ch, nil
}

// checkNotifyChannelRoom refuses a channel whose name or URL hash the tenant already
// has, and any channel beyond the per-tenant cap.
func checkNotifyChannelRoom(existing []*NotifyChannel, name, urlHash string) error {
	for _, c := range existing {
		if c.Name == name || subtle.ConstantTimeCompare([]byte(c.URLHash), []byte(urlHash)) == 1 {
			return ErrNotifyChannelConflict
		}
	}
	if len(existing) >= notifyChannelMaxPerTenant {
		return ErrNotifyChannelLimit
	}
	return nil
}

func (s *NotifyChannelStore) writeChannel(ctx context.Context, ch *NotifyChannel) error {
	data, err := json.Marshal(ch)
	if err != nil {
		return fmt.Errorf("failed to encode notify channel: %w", err)
	}
	entry := &cfgconfig.ConfigEntry{
		Key: notifyChannelKey(ch.TenantID, ch.ID), Data: data, Format: cfgconfig.ConfigFormatJSON,
		Tags: []string{"notify-channel"}, Source: "notify-channel-store",
	}
	entry.CreatedBy, entry.UpdatedBy = ch.CreatedBy, ch.CreatedBy
	if err := s.configs.StoreConfig(ctx, entry); err != nil {
		return fmt.Errorf("failed to store notify channel: %w", err)
	}
	return nil
}

func decodeNotifyChannel(entry *cfgconfig.ConfigEntry) (*NotifyChannel, error) {
	c := new(NotifyChannel)
	if err := json.Unmarshal(entry.Data, c); err != nil {
		return nil, fmt.Errorf("failed to decode notify channel: %w", err)
	}
	if entry.Key == nil {
		return nil, errNotifyChannelKeyMismatch
	}
	// The record body must agree with the key it is stored under.
	if c.ID != entry.Key.Name || c.TenantID != entry.Key.TenantID {
		return nil, errNotifyChannelKeyMismatch
	}
	return c, nil
}

func (s *NotifyChannelStore) list(ctx context.Context, filter *cfgconfig.ConfigFilter) ([]*NotifyChannel, error) {
	filter.Namespace = notifyChannelConfigNamespace
	entries, err := s.configs.ListConfigs(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("failed to list notify channels: %w", err)
	}
	out := make([]*NotifyChannel, 0, len(entries))
	skipped := 0
	var first *cfgconfig.ConfigKey
	for _, e := range entries {
		c, err := decodeNotifyChannel(e)
		if err != nil {
			// One bad record must not take a tenant's registry down. The channel it
			// stood for matches nothing (that channel fails closed), and DELETE can
			// still remove it by its storage key.
			if skipped == 0 {
				first = e.Key
			}
			skipped++
			continue
		}
		out = append(out, c)
	}
	if skipped > 0 {
		s.logSkipped(skipped, first)
	}
	return out, nil
}

// logSkipped records, once per list call, that records failed to decode.
func (s *NotifyChannelStore) logSkipped(count int, first *cfgconfig.ConfigKey) {
	tenant, id := "", ""
	if first != nil {
		tenant, id = logging.SanitizeLogValue(first.TenantID), logging.SanitizeLogValue(first.Name)
	}
	s.logger.Warn("Skipped unreadable notify channel records",
		"count", count, "first_tenant", tenant, "first_id", id)
}

// listTenant returns the channels registered in exactly tenantID.
func (s *NotifyChannelStore) listTenant(ctx context.Context, tenantID string) ([]*NotifyChannel, error) {
	all, err := s.list(ctx, &cfgconfig.ConfigFilter{TenantID: tenantID})
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, c := range all {
		if c.TenantID == tenantID {
			out = append(out, c)
		}
	}
	return out, nil
}

// List returns the channels of the given tenants, ordered by creation time then id.
// The caller resolves the subtree, as for AutomationGrantStore.List.
func (s *NotifyChannelStore) List(ctx context.Context, subtreeTenantIDs []string) ([]*NotifyChannel, error) {
	var out []*NotifyChannel
	seen := map[string]bool{}
	for _, tenantID := range subtreeTenantIDs {
		if seen[tenantID] {
			continue
		}
		seen[tenantID] = true
		channels, err := s.listTenant(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		out = append(out, channels...)
	}
	sortNotifyChannels(out)
	return out, nil
}

func sortNotifyChannels(channels []*NotifyChannel) {
	sort.Slice(channels, func(i, j int) bool {
		if !channels[i].CreatedAt.Equal(channels[j].CreatedAt) {
			return channels[i].CreatedAt.Before(channels[j].CreatedAt)
		}
		return channels[i].ID < channels[j].ID
	})
}

// findByID locates a channel whose tenant is not known (the route carries only the id).
func (s *NotifyChannelStore) findByID(ctx context.Context, id string) (*NotifyChannel, error) {
	all, err := s.list(ctx, &cfgconfig.ConfigFilter{Names: []string{id}})
	if err != nil {
		return nil, err
	}
	for _, c := range all {
		if c.ID == id {
			return c, nil
		}
	}
	return nil, ErrNotifyChannelNotFound
}

// validNotifyChannelID reports whether id has the shape of a channel id: the hex
// of automationGrantIDBytes random bytes. Anything else cannot name a channel.
func validNotifyChannelID(id string) bool {
	if len(id) != hex.EncodedLen(automationGrantIDBytes) {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

// locate finds the channel stored under id for a removal. An unreadable record (it
// does not decode, or its body disagrees with its key) is returned as a record
// that carries only the id and the tenant of its storage key, so it can be
// authorized, audited and removed like any other. The second result reports that case.
func (s *NotifyChannelStore) locate(ctx context.Context, id string) (*NotifyChannel, bool, error) {
	entries, err := s.configs.ListConfigs(ctx, &cfgconfig.ConfigFilter{Namespace: notifyChannelConfigNamespace, Names: []string{id}})
	if err != nil {
		return nil, false, fmt.Errorf("failed to look up notify channel: %w", err)
	}
	for _, e := range entries {
		if e.Key == nil || e.Key.Name != id {
			continue
		}
		if c, err := decodeNotifyChannel(e); err == nil {
			return c, false, nil
		}
		return &NotifyChannel{ID: id, TenantID: e.Key.TenantID}, true, nil
	}
	return nil, false, ErrNotifyChannelNotFound
}

// Delete removes a channel. A notify step naming its URL is refused from the next
// call on.
func (s *NotifyChannelStore) Delete(ctx context.Context, tenantID, id string) error {
	if err := s.configs.DeleteConfig(ctx, notifyChannelKey(tenantID, id)); err != nil {
		if errors.Is(err, cfgconfig.ErrConfigNotFound) || isConfigNotFound(err) {
			return ErrNotifyChannelNotFound
		}
		return fmt.Errorf("failed to delete notify channel: %w", err)
	}
	return nil
}

// IsTenantChannel reports whether rawURL is a channel registered in exactly
// tenantID. A channel of a parent, child or sibling tenant does not count. A read
// error is returned with false, so the caller refuses.
func (s *NotifyChannelStore) IsTenantChannel(ctx context.Context, tenantID, rawURL string) (bool, error) {
	if s == nil {
		return false, errors.New("notify channel store is not available")
	}
	if strings.TrimSpace(tenantID) == "" || rawURL == "" {
		return false, nil
	}
	channels, err := s.listTenant(ctx, tenantID)
	if err != nil {
		return false, err
	}
	want := []byte(hashNotifyURL(rawURL))
	found := false
	for _, c := range channels {
		if subtle.ConstantTimeCompare([]byte(c.URLHash), want) == 1 {
			found = true
		}
	}
	return found, nil
}

// NotifyChannelResolver returns the resolver to install on the workflow engine
// (workflow.WithNotifyChannels). It answers from the notify channel store the
// server holds when it is asked, so it can be built before the store is wired. With
// no store it refuses every destination.
func (s *Server) NotifyChannelResolver() workflow.NotifyChannelResolver {
	return serverNotifyChannelResolver{s: s}
}

// serverNotifyChannelResolver reads the store through the server on every call.
type serverNotifyChannelResolver struct{ s *Server }

var _ workflow.NotifyChannelResolver = serverNotifyChannelResolver{}

func (r serverNotifyChannelResolver) IsTenantChannel(ctx context.Context, tenantID, rawURL string) (bool, error) {
	return r.s.NotifyChannelStore().IsTenantChannel(ctx, tenantID, rawURL)
}
