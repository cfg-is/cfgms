// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// PayloadDigester makes the keyed digest that names a signed payload in an audit entry.
type PayloadDigester struct {
	sealer queueSealer
}

// NewPayloadDigester returns a digester with a key derived from the controller secret
// in secrets.
func NewPayloadDigester(secrets secretsif.SecretStore, logger logging.Logger) *PayloadDigester {
	return &PayloadDigester{sealer: queueSealer{
		secrets: secrets, logger: loggerOrNoop(logger), loadTimeout: requestKeyLoadTimeout,
	}}
}

// Digest returns the lowercase hex HMAC-SHA256 of tenantID, a zero byte and payload, and
// the identifier of the controller secret its key is derived from. The same payload has
// the same digest within a tenant and another one in every other tenant.
func (d *PayloadDigester) Digest(ctx context.Context, tenantID string, payload []byte) (digest, keyID string, err error) {
	if d == nil {
		return "", "", errors.New("no payload digester")
	}
	// A canceled request must not leave a failed key load behind for the others.
	keys, err := d.sealer.keys(context.WithoutCancel(ctx))
	if err != nil {
		return "", "", err
	}
	mac := hmac.New(sha256.New, keys.auditKey)
	mac.Write([]byte(tenantID))
	mac.Write([]byte{0})
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil)), keys.id, nil
}
