// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package config_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardconfig "github.com/cfgis/cfgms/features/config/stewardtypes"
	pkgconfig "github.com/cfgis/cfgms/pkg/config"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// checkedClusters is a cluster membership source that can report a read
// failure: MemberClustersChecked answers err, or the one cluster name.
type checkedClusters struct {
	name string
	err  error
}

// MemberClusters is the unchecked answer, which ignores the read failure the
// way a membership built from whatever could be read does.
func (c checkedClusters) MemberClusters(string) []string { return nil }

func (c checkedClusters) MemberClustersChecked(context.Context, string) ([]string, error) {
	if c.err != nil {
		return nil, c.err
	}
	return []string{c.name}, nil
}

// TestResolveConfiguration_CheckedClusterMembership: with a membership source
// that implements MemberClustersChecked the resolver uses it: the cluster
// layer applies, and a membership read failure fails the resolution instead
// of resolving without the cluster layer.
func TestResolveConfiguration_CheckedClusterMembership(t *testing.T) {
	readFault := errors.New("fleet DNA store unavailable")
	for name, tc := range map[string]struct {
		clusters checkedClusters
		wantErr  bool
	}{
		"membership read": {clusters: checkedClusters{name: "ld-cluster"}},
		"read failure":    {clusters: checkedClusters{err: readFault}, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newLauncherDeclarationEnv(t, func(router pkgconfigRouter, tenants business.TenantStore) *pkgconfig.InheritanceResolver {
				return pkgconfig.NewInheritanceResolverWithClusters(router, tenants, tc.clusters)
			})
			cluster := &stewardconfig.StewardConfig{}
			cluster.Steward.ConvergeInterval = "9m"
			e.storeRaw(&cfgconfig.ConfigKey{TenantID: ldCtrlClient, Namespace: "cluster-policies", Name: "ld-cluster"}, cluster)

			eff, err := e.resolver.ResolveConfiguration(e.ctx, ldCtrlClient, ldSteward)
			if tc.wantErr {
				require.ErrorIs(t, err, readFault)
				assert.Nil(t, eff, "no configuration is resolved without the cluster layer")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "9m", eff.Config.Steward.ConvergeInterval, "the cluster layer applies")
		})
	}
}
