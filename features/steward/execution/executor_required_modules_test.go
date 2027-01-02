// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package execution_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/test/bufconn"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/modules/approval"
	"github.com/cfgis/cfgms/features/controller/modules/cache"
	"github.com/cfgis/cfgms/features/controller/service"
	controllertransport "github.com/cfgis/cfgms/features/controller/transport"
	"github.com/cfgis/cfgms/features/steward/execution"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	moduleruntime "github.com/cfgis/cfgms/features/steward/modules/runtime"
	cfgcert "github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	pkgtrust "github.com/cfgis/cfgms/pkg/modules/trust"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/testutil"
	"github.com/cfgis/cfgms/pkg/testutil/buildinputs"
	"github.com/cfgis/cfgms/pkg/transport/tenantqueue"
)

const rmStewardID = "steward-required-modules"

var (
	moduleBuildMu sync.Mutex
	// moduleBuilds holds the built yaml_module binaries by their linker flags.
	moduleBuilds = map[string][]byte{}
)

// requiredModuleBytes returns the real yaml_module test binary, so the
// published bundle carries a runnable module.
func requiredModuleBytes(t *testing.T) []byte {
	t.Helper()
	return moduleBytes(t, "")
}

// moduleBytes builds (once per ldflags) the yaml_module binary and returns it.
func moduleBytes(t *testing.T, ldflags string) []byte {
	t.Helper()
	// Built in a subprocess; Track makes the test cache key on its sources.
	require.NoError(t, buildinputs.Track("./testdata/yaml_module"))
	moduleBuildMu.Lock()
	defer moduleBuildMu.Unlock()
	if data, ok := moduleBuilds[ldflags]; ok {
		return data
	}
	bin := filepath.Join(t.TempDir(), "yaml_module")
	if goruntime.GOOS == "windows" {
		bin += ".exe"
	}
	// #nosec G204 -- fixed package path; ldflags come from the tests.
	out, err := exec.Command("go", "build", "-ldflags", ldflags, "-o", bin, "./testdata/yaml_module").CombinedOutput()
	require.NoError(t, err, "build yaml_module: %s", out)
	data, err := os.ReadFile(bin)
	require.NoError(t, err)
	moduleBuilds[ldflags] = data
	return data
}

// rmFixture serves the REAL FetchModuleBundle handler over a real ModuleCache
// loaded through ApprovalWorkflow, in-process over gRPC.
type rmFixture struct {
	t        *testing.T
	workflow *approval.ApprovalWorkflow
	cfgSvc   *service.ConfigurationServiceV2
	client   transportpb.StewardTransportClient
	root     string
	fetches  atomic.Int32
	// timeLeft is the time the last request still had, 0 when it had no limit.
	timeLeft atomic.Int64
	// rewrite and mutate, when set, change the request and each chunk in transit. Set them
	// between applies only.
	rewrite func(*transportpb.FetchModuleBundleRequest)
	mutate  func(*transportpb.ModuleBundleChunk)
}

type countingService struct {
	transportpb.UnimplementedStewardTransportServer
	f       *rmFixture
	handler *controllertransport.ModuleBundleHandler
	ctx     context.Context
}

func (s *countingService) FetchModuleBundle(req *transportpb.FetchModuleBundleRequest, stream grpc.ServerStreamingServer[transportpb.ModuleBundleChunk]) error {
	s.f.fetches.Add(1)
	s.f.timeLeft.Store(0)
	if deadline, ok := stream.Context().Deadline(); ok {
		s.f.timeLeft.Store(int64(time.Until(deadline)))
	}
	if s.f.rewrite != nil {
		s.f.rewrite(req)
	}
	return s.handler.HandleGRPC(s.ctx, req, &ctxStream{ServerStreamingServer: stream, ctx: s.ctx, mutate: s.f.mutate})
}

type ctxStream struct {
	grpc.ServerStreamingServer[transportpb.ModuleBundleChunk]
	ctx    context.Context
	mutate func(*transportpb.ModuleBundleChunk)
}

func (s *ctxStream) Context() context.Context { return s.ctx }

func (s *ctxStream) Send(c *transportpb.ModuleBundleChunk) error {
	if s.mutate != nil {
		s.mutate(c)
	}
	return s.ServerStreamingServer.Send(c)
}

func newRMFixture(t *testing.T) *rmFixture {
	t.Helper()
	sm := pkgtesting.SetupTestStorage(t)
	ctrl := service.NewControllerService(logging.NewNoopLogger())
	cfgSvc := service.NewConfigurationServiceV2(logging.NewNoopLogger(), sm, ctrl)
	require.NoError(t, sm.GetTenantStore().CreateTenant(ctxkeys.WithSystem(context.Background()),
		&business.TenantData{ID: "tenant-x", Name: "tenant-x", Status: business.TenantStatusActive}))

	mc, err := cache.New(filepath.Join(t.TempDir(), "module-cache"))
	require.NoError(t, err)
	mc.SetApprovalStore(pkgtesting.SetupTestModuleApprovalStore())

	ca, err := cfgcert.NewCA(&cfgcert.CAConfig{Organization: "CFGMS Required Modules Test", Country: "US", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))
	cert, err := ca.GenerateClientCertificate(&cfgcert.ClientCertConfig{CommonName: rmStewardID, ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	block, _ := pem.Decode(cert.CertificatePEM)
	require.NotNil(t, block)
	x509Cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	peerCtx := peer.NewContext(ctxkeys.WithSystem(context.Background()), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{x509Cert}, VerifiedChains: [][]*x509.Certificate{{x509Cert}}, HandshakeComplete: true,
	}}})

	f := &rmFixture{t: t, workflow: approval.New(mc), cfgSvc: cfgSvc, root: filepath.Join(t.TempDir(), "modules")}
	svc := &countingService{
		f:       f,
		ctx:     peerCtx,
		handler: controllertransport.NewModuleBundleHandler(mc, cfgSvc, ctrl, tenantqueue.NewTenantQueue(), logging.NewNoopLogger()),
	}
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	transportpb.RegisterStewardTransportServer(srv, svc)
	go func() { _ = srv.Serve(lis) }()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close(); srv.Stop() })
	f.client = transportpb.NewStewardTransportClient(conn)
	require.NoError(t, ctrl.RegisterSteward(rmStewardID, "tenant-x", "localhost:4433", "connected"))

	t.Setenv(install.BundleDirEnvVar, f.root)
	return f
}

// publish signs, ingests and approves a bundle of the real echo module, and
// records it as required by the steward's configuration.
func (f *rmFixture) publish(publisher, name, version string) {
	f.t.Helper()
	f.publishBinary(publisher, name, version, requiredModuleBytes(f.t))
}

// publishBinary is publish with the given module binary.
func (f *rmFixture) publishBinary(publisher, name, version string, binary []byte) {
	f.t.Helper()
	own := goruntime.GOOS + "-" + goruntime.GOARCH
	sb := testutil.NewSignedBundle(f.t, testutil.BundleOptions{
		Publisher: publisher, Name: name, Version: version,
		BinaryContent: map[string][]byte{own: binary},
	})
	_, err := f.workflow.EvaluateAndStore(sb.Bundle, pkgtrust.NewInMemoryTrustStore())
	require.NoError(f.t, err)
	require.NoError(f.t, f.workflow.Approve(sb.ContentAddress()))
	cfg := &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{
			ID: rmStewardID, Logging: stewardtypes.LoggingConfig{Level: "info"},
			ErrorHandling: stewardtypes.ErrorHandlingConfig{
				ModuleLoadFailure: stewardtypes.ActionContinue, ResourceFailure: stewardtypes.ActionWarn, ConfigurationError: stewardtypes.ActionFail,
			},
		},
		Modules:         map[string]string{"directory": "directory"},
		Resources:       []stewardtypes.ResourceConfig{{Name: "d", Module: "directory", Config: map[string]interface{}{"path": "/tmp/x", "permissions": "755"}}},
		RequiredModules: []stewardtypes.RequiredModule{{Name: publisher + "/" + name, Version: version}},
	}
	require.NoError(f.t, f.cfgSvc.SetConfiguration(ctxkeys.WithSystem(context.Background()), "tenant-x", rmStewardID, cfg))
}

func (f *rmFixture) installer(mode stewardtypes.ModuleTrustMode) *install.Installer {
	return &install.Installer{Root: f.root, Mode: mode, Enforcer: pkgtrust.NewStewardTrustEnforcer(), Client: f.client}
}

func shortRuntimeDir(t *testing.T) string {
	t.Helper()
	if goruntime.GOOS == "windows" {
		return t.TempDir()
	}
	base, err := os.MkdirTemp("/tmp", "cfgms-exec-rt-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	return base
}

func newRMExecutor(t *testing.T, mode stewardtypes.ModuleTrustMode, installer execution.ModuleInstaller) *execution.Executor {
	t.Helper()
	return newRMExecutorWithLogger(t, mode, installer, logging.NewNoopLogger())
}

func newRMExecutorWithLogger(t *testing.T, mode stewardtypes.ModuleTrustMode, installer execution.ModuleInstaller, logger logging.Logger) *execution.Executor {
	t.Helper()
	return newRMExecutorWithConfig(t, &execution.ExecutorConfig{Logger: logger, ModuleTrustMode: mode}, installer)
}

// newRMExecutorWithConfig is an executor of cfg with a module runtime of its own.
func newRMExecutorWithConfig(t *testing.T, cfg *execution.ExecutorConfig, installer execution.ModuleInstaller) *execution.Executor {
	t.Helper()
	cfg.ModuleRuntime = moduleruntime.NewModuleRuntime(shortRuntimeDir(t))
	ex, err := execution.NewExecutor(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { execution.ExecutorFactory(ex).UnloadAllModules() })
	if installer != nil {
		ex.SetModuleInstaller(installer)
	}
	return ex
}

// rmConfig builds a config with the given required modules, one resource using
// module `used` and a sibling directory resource.
func rmConfig(t *testing.T, siblingDir string, used string, required ...stewardtypes.RequiredModule) []byte {
	t.Helper()
	siblingCfg := map[string]interface{}{
		"type": "directory", "allowed_base_path": filepath.Dir(siblingDir), "path": siblingDir,
	}
	if goruntime.GOOS != "windows" {
		// NTFS has no Unix permission bits; the directory module rejects them there.
		siblingCfg["permissions"] = 493
	}
	cfg := map[string]interface{}{
		"steward": map[string]interface{}{"id": "s", "logging": map[string]string{"level": "info"}},
		"resources": []map[string]interface{}{
			{"name": "uses-module", "module": used, "config": map[string]interface{}{"key": "value"}},
			{"name": "sibling", "module": "directory", "config": siblingCfg},
		},
		"required_modules": required,
	}
	data, err := json.Marshal(cfg)
	require.NoError(t, err)
	return data
}

func TestApplyConfiguration_PullsMissingRequiredModule(t *testing.T) {
	f := newRMFixture(t)
	f.publish("acme-corp", "widget", "1.0.0")
	req := stewardtypes.RequiredModule{Name: "acme-corp/widget", Version: "1.0.0"}
	ex := newRMExecutor(t, stewardtypes.ModuleTrustModeController, f.installer(stewardtypes.ModuleTrustModeController))
	sibling := filepath.Join(t.TempDir(), "sibling")
	cfgBytes := rmConfig(t, sibling, "widget", req)

	report, err := ex.ApplyConfiguration(context.Background(), cfgBytes, "v1")
	require.NoError(t, err)
	assert.Equal(t, int32(1), f.fetches.Load(), "the missing module is fetched once")
	left := time.Duration(f.timeLeft.Load())
	assert.Greater(t, left, 10*time.Minute, "a large bundle on a slow line has time to arrive")
	assert.LessOrEqual(t, left, 15*time.Minute, "a fetch that stands still ends")
	require.Contains(t, report.Modules, "widget")
	assert.Equal(t, "OK", report.Modules["widget"].Status, "the pulled module's resource converges in the same apply: %v", report.Modules["widget"].Details)
	assert.Equal(t, "OK", report.Status)
	assert.DirExists(t, sibling)

	// Applying again with the module present performs no fetch.
	report, err = ex.ApplyConfiguration(context.Background(), cfgBytes, "v1")
	require.NoError(t, err)
	assert.Equal(t, int32(1), f.fetches.Load(), "an installed module is not fetched again")
	assert.Equal(t, "OK", report.Status)
}

// Monitor mode reports drift and changes no resource. The modules that the
// configuration requires are still installed: without them there is nothing to read.
func TestApplyConfiguration_MonitorModeInstallsRequiredModules(t *testing.T) {
	f := newRMFixture(t)
	f.publish("acme-corp", "widget", "1.0.0")
	req := stewardtypes.RequiredModule{Name: "acme-corp/widget", Version: "1.0.0"}
	ex := newRMExecutor(t, stewardtypes.ModuleTrustModeController, f.installer(stewardtypes.ModuleTrustModeController))
	ex.SetDriftMode(stewardtypes.DriftModeMonitor)
	sibling := filepath.Join(t.TempDir(), "sibling")

	report, err := ex.ApplyConfiguration(context.Background(), rmConfig(t, sibling, "widget", req), "v1")
	require.NoError(t, err)
	assert.Equal(t, int32(1), f.fetches.Load(), "the missing module is fetched")
	assert.FileExists(t, filepath.Join(f.root, "widget", "module.yaml"), "the fetched module is installed")
	require.Contains(t, report.Modules, "widget")
	assert.NotEqual(t, "ERROR", report.Modules["widget"].Status, "the installed module is loaded: %v", report.Modules["widget"].Details)
	assert.NoDirExists(t, sibling, "monitor mode changes no resource")
}

func TestApplyConfiguration_FailedPullFailsOnlyDependentResources(t *testing.T) {
	f := newRMFixture(t)
	f.publish("acme-corp", "widget", "1.0.0")
	// Version 2.0.0 was never published.
	req := stewardtypes.RequiredModule{Name: "acme-corp/widget", Version: "2.0.0"}
	ex := newRMExecutor(t, stewardtypes.ModuleTrustModeController, f.installer(stewardtypes.ModuleTrustModeController))
	sibling := filepath.Join(t.TempDir(), "sibling")

	report, err := ex.ApplyConfiguration(context.Background(), rmConfig(t, sibling, "widget", req), "v1")
	require.NoError(t, err)
	assert.Equal(t, "ERROR", report.Status)
	assert.Equal(t, "ERROR", report.Modules["widget"].Status)
	assert.Contains(t, fmt.Sprint(report.Modules["widget"].Details["errors"]), "acme-corp/widget@2.0.0")
	assert.Equal(t, "OK", report.Modules["directory"].Status, "sibling resources still converge")
	assert.DirExists(t, sibling)
}

// A module can serve something other than a resource, such as live queries: its failed pull
// is reported although no resource names it. A stdlib name in the list harms nothing then.
func TestApplyConfiguration_FailedModuleWithoutResourceIsReported(t *testing.T) {
	f := newRMFixture(t)
	ex := newRMExecutor(t, stewardtypes.ModuleTrustModeController, f.installer(stewardtypes.ModuleTrustModeController))
	apply := func(req stewardtypes.RequiredModule) *cpTypes.ConfigStatusReport {
		data, err := json.Marshal(map[string]interface{}{
			"steward": map[string]interface{}{"id": "s"}, "resources": []interface{}{},
			"required_modules": []stewardtypes.RequiredModule{req},
		})
		require.NoError(t, err)
		report, err := ex.ApplyConfiguration(context.Background(), data, "v1")
		require.NoError(t, err)
		return report
	}

	report := apply(stewardtypes.RequiredModule{Name: "acme-corp/widget", Version: "2.0.0"})
	assert.Equal(t, "ERROR", report.Status)
	assert.Equal(t, "ERROR", report.Modules["widget"].Status)
	assert.Contains(t, report.Modules["widget"].Message, "acme-corp/widget@2.0.0")

	report = apply(stewardtypes.RequiredModule{Name: "acme-corp/file", Version: "1.0.0"})
	assert.Equal(t, "OK", report.Status)
	assert.Empty(t, report.Modules)
}

func TestApplyConfiguration_StrictUntrustedPublisherFailsDependentOnly(t *testing.T) {
	f := newRMFixture(t)
	f.publish("acme-corp", "widget", "1.0.0")
	req := stewardtypes.RequiredModule{Name: "acme-corp/widget", Version: "1.0.0"}
	// Strict mode, acme-corp is not an additional trusted publisher.
	ex := newRMExecutor(t, stewardtypes.ModuleTrustModeStrict, f.installer(stewardtypes.ModuleTrustModeStrict))
	sibling := filepath.Join(t.TempDir(), "sibling")
	cfgBytes := rmConfig(t, sibling, "widget", req)

	report, err := ex.ApplyConfiguration(context.Background(), cfgBytes, "v1")
	require.NoError(t, err)
	assert.Equal(t, "ERROR", report.Modules["widget"].Status)
	assert.Contains(t, fmt.Sprint(report.Modules["widget"].Details["errors"]), "security failure")
	assert.Equal(t, "OK", report.Modules["directory"].Status)
	assert.DirExists(t, sibling)
	entries, _ := os.ReadDir(f.root)
	assert.Empty(t, entries, "nothing is installed")

	// Not retried by a convergence re-run of the same configuration.
	fetched := f.fetches.Load()
	_, err = ex.ApplyConfiguration(context.Background(), cfgBytes, "v1")
	require.NoError(t, err)
	assert.Equal(t, fetched, f.fetches.Load(), "a security refusal is not retried until the next config apply")
}

func TestApplyConfiguration_StdlibRequiredModuleIsNotFetched(t *testing.T) {
	f := newRMFixture(t)
	req := stewardtypes.RequiredModule{Name: "acme-corp/file", Version: "1.0.0"}
	logs := &warnCapturingLogger{}
	ex := newRMExecutorWithLogger(t, stewardtypes.ModuleTrustModeController, f.installer(stewardtypes.ModuleTrustModeController), logs)
	sibling := filepath.Join(t.TempDir(), "sibling")

	report, err := ex.ApplyConfiguration(context.Background(), rmConfig(t, sibling, "file", req), "v1")
	require.NoError(t, err)
	assert.Equal(t, int32(0), f.fetches.Load(), "a stdlib name triggers no fetch")
	assert.Equal(t, "ERROR", report.Modules["file"].Status)
	assert.Contains(t, fmt.Sprint(report.Modules["file"].Details["errors"]), "provided by the installer, not by required_modules")
	assert.Contains(t, warnings(logs, "module", "reason"),
		"Required module refused | acme-corp/file@1.0.0 | provided by the installer, not by required_modules")
	assert.Equal(t, "OK", report.Modules["directory"].Status)
}

func TestApplyConfiguration_RequiredModuleInstalledByOtherPublisherFails(t *testing.T) {
	f := newRMFixture(t)
	f.publish("acme-corp", "widget", "1.0.0")
	ex := newRMExecutor(t, stewardtypes.ModuleTrustModeController, f.installer(stewardtypes.ModuleTrustModeController))
	sibling := filepath.Join(t.TempDir(), "sibling")
	good := stewardtypes.RequiredModule{Name: "acme-corp/widget", Version: "1.0.0"}
	_, err := ex.ApplyConfiguration(context.Background(), rmConfig(t, sibling, "widget", good), "v1")
	require.NoError(t, err)

	other := stewardtypes.RequiredModule{Name: "vendor-a/widget", Version: "1.0.0"}
	report, err := ex.ApplyConfiguration(context.Background(), rmConfig(t, sibling, "widget", other), "v2")
	require.NoError(t, err)
	assert.Equal(t, "ERROR", report.Modules["widget"].Status, "a module installed under another publisher is a failure, not skipped")
}

func TestApplyConfiguration_NoInstallerLeavesBehaviourUnchanged(t *testing.T) {
	_ = newRMFixture(t) // sets an empty bundle dir
	ex := newRMExecutor(t, stewardtypes.ModuleTrustModeController, nil)
	sibling := filepath.Join(t.TempDir(), "sibling")
	req := stewardtypes.RequiredModule{Name: "acme-corp/widget", Version: "1.0.0"}

	report, err := ex.ApplyConfiguration(context.Background(), rmConfig(t, sibling, "widget", req), "v1")
	require.NoError(t, err)
	assert.NotContains(t, fmt.Sprint(report.Modules["widget"].Details["errors"]), "required module")
	entries, _ := os.ReadDir(os.Getenv(install.BundleDirEnvVar))
	assert.Empty(t, entries, "nothing is installed without an installer")
	assert.Equal(t, "OK", report.Modules["directory"].Status)
}

// applyRequired applies a configuration without resources that requires the given modules.
func applyRequired(t *testing.T, ex *execution.Executor, required ...stewardtypes.RequiredModule) *cpTypes.ConfigStatusReport {
	t.Helper()
	data, err := json.Marshal(map[string]interface{}{
		"steward": map[string]interface{}{"id": "s"}, "resources": []interface{}{}, "required_modules": required,
	})
	require.NoError(t, err)
	report, err := ex.ApplyConfiguration(context.Background(), data, "v1")
	require.NoError(t, err)
	return report
}

// warnings returns the message of each warning with the values of the given keys.
func warnings(l *warnCapturingLogger, keys ...string) []string {
	var out []string
	for _, e := range l.warnEntries() {
		line := e.msg
		for _, key := range keys {
			if v, ok := findKV(e.kvs, key); ok {
				line += fmt.Sprintf(" | %v", v)
			}
		}
		out = append(out, line)
	}
	return out
}

// Each refusal for a security reason is kept, with its message, until the next configuration
// sync: a repeated apply does not fetch again.
func TestApplyConfiguration_SecurityFailureIsKeptUntilNextSync(t *testing.T) {
	cases := []struct {
		name, version string
		cause         error
		rewrite       func(*transportpb.FetchModuleBundleRequest)
		mutate        func(*transportpb.ModuleBundleChunk)
	}{
		{name: "binary digest", version: "1.0.0", cause: install.ErrBinaryDigestMismatch,
			mutate: func(c *transportpb.ModuleBundleChunk) {
				if len(c.GetData()) > 0 {
					c.Data[0] ^= 0xff
				}
			}},
		{name: "content hash", version: "1.0.0", cause: install.ErrContentHashMismatch,
			mutate: func(c *transportpb.ModuleBundleChunk) {
				if h := c.GetHeader(); h != nil {
					h.Manifest = append(h.Manifest, '#')
				}
			}},
		{name: "identity", version: "2.0.0", cause: install.ErrIdentityMismatch,
			rewrite: func(r *transportpb.FetchModuleBundleRequest) { r.Version = "1.0.0" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newRMFixture(t)
			f.publish("acme-corp", "widget", "1.0.0")
			f.rewrite, f.mutate = tc.rewrite, tc.mutate
			logs := &warnCapturingLogger{}
			installer := f.installer(stewardtypes.ModuleTrustModeController)
			ex := newRMExecutorWithLogger(t, stewardtypes.ModuleTrustModeController, installer, logs)
			req := stewardtypes.RequiredModule{Name: "acme-corp/widget", Version: tc.version}
			want := fmt.Sprintf("security failure: required module acme-corp/widget@%s could not be installed: %s", tc.version, tc.cause)

			for range 2 {
				assert.Equal(t, want, applyRequired(t, ex, req).Modules["widget"].Message)
				assert.Equal(t, int32(1), f.fetches.Load())
			}
			failure := fmt.Sprintf("Required module install failed | acme-corp/widget@%s | %s", tc.version, tc.cause)
			got := warnings(logs, "module", "error")
			assert.Contains(t, got, failure)
			assert.Equal(t, 1, strings.Count(strings.Join(got, "\n"), failure), "a kept failure is not logged again")

			// The next sync tries again, and the module installs once nothing is wrong.
			f.rewrite, f.mutate = nil, nil
			ex.SetModuleInstaller(installer)
			good := stewardtypes.RequiredModule{Name: "acme-corp/widget", Version: "1.0.0"}
			assert.Equal(t, "OK", applyRequired(t, ex, good).Status)
			assert.Equal(t, int32(2), f.fetches.Load())
		})
	}
}

// Any other failure is tried again at the next apply of the same configuration.
func TestApplyConfiguration_FailedFetchIsRetried(t *testing.T) {
	f := newRMFixture(t)
	ex := newRMExecutor(t, stewardtypes.ModuleTrustModeController, f.installer(stewardtypes.ModuleTrustModeController))
	req := stewardtypes.RequiredModule{Name: "acme-corp/widget", Version: "1.0.0"}
	want := "required module acme-corp/widget@1.0.0 could not be installed: " + install.ErrFetchFailed.Error()

	for i := range 2 {
		m := applyRequired(t, ex, req).Modules["widget"]
		assert.Equal(t, want, m.Message)
		assert.Equal(t, []string{want}, m.Details["errors"])
		assert.Equal(t, int32(i+1), f.fetches.Load())
	}
	f.publish("acme-corp", "widget", "1.0.0")
	assert.Equal(t, "OK", applyRequired(t, ex, req).Status)
}

// An entry that is not publisher/name is ignored with a warning; the entries after it count.
func TestApplyConfiguration_RequiredModuleWithoutCoordinateIsIgnored(t *testing.T) {
	f := newRMFixture(t)
	logs := &warnCapturingLogger{}
	ex := newRMExecutorWithLogger(t, stewardtypes.ModuleTrustModeController, f.installer(stewardtypes.ModuleTrustModeController), logs)

	report := applyRequired(t, ex,
		stewardtypes.RequiredModule{Name: "widget", Version: "1.0.0"},
		stewardtypes.RequiredModule{Name: "/widget", Version: "1.0.0"},
		stewardtypes.RequiredModule{Name: "acme-corp/", Version: "1.0.0"})
	assert.Equal(t, "OK", report.Status)
	assert.Empty(t, report.Modules)
	assert.Zero(t, f.fetches.Load())
	const ignored = "Ignoring required module without publisher/name form | "
	got := warnings(logs, "module")
	require.Len(t, got, 4, "%v", got)
	assert.Equal(t, []string{ignored + "widget", ignored + "/widget", ignored + "acme-corp/"}, got[1:])

	report = applyRequired(t, ex,
		stewardtypes.RequiredModule{Name: "widget", Version: "1.0.0"},
		stewardtypes.RequiredModule{Name: "acme-corp/widget", Version: "1.0.0"})
	assert.Contains(t, report.Modules["widget"].Message, "acme-corp/widget@1.0.0")
}

// One module that fails does not stop the ones after it, and an entry that installs does not
// take back the failure of another entry with the same module name.
func TestApplyConfiguration_RequiredModulesAreIndependent(t *testing.T) {
	f := newRMFixture(t)
	f.publish("acme-corp", "widget", "1.0.0")
	ex := newRMExecutor(t, stewardtypes.ModuleTrustModeController, f.installer(stewardtypes.ModuleTrustModeController))
	good := stewardtypes.RequiredModule{Name: "acme-corp/widget", Version: "1.0.0"}

	report := applyRequired(t, ex, stewardtypes.RequiredModule{Name: "vendor-a/gadget", Version: "1.0.0"}, good)
	assert.Equal(t, "ERROR", report.Status)
	assert.Len(t, report.Modules, 1)
	assert.Contains(t, report.Modules["gadget"].Message, "vendor-a/gadget@1.0.0")
	assert.DirExists(t, filepath.Join(f.root, "widget"))

	report = applyRequired(t, ex,
		stewardtypes.RequiredModule{Name: "vendor-a/widget", Version: "1.0.0"},
		stewardtypes.RequiredModule{Name: "vendor-b/widget", Version: "1.0.0"}, good)
	assert.Contains(t, report.Modules["widget"].Message, "vendor-b/widget@1.0.0", "the last failure is reported")
}

// A damaged directory next to an installed module is logged and does not cause a new fetch.
func TestApplyConfiguration_DamagedSiblingDoesNotHideInstalledModule(t *testing.T) {
	f := newRMFixture(t)
	f.publish("acme-corp", "widget", "1.0.0")
	logs := &warnCapturingLogger{}
	ex := newRMExecutorWithLogger(t, stewardtypes.ModuleTrustModeController, f.installer(stewardtypes.ModuleTrustModeController), logs)
	req := stewardtypes.RequiredModule{Name: "acme-corp/widget", Version: "1.0.0"}
	require.Equal(t, "OK", applyRequired(t, ex, req).Status)
	require.NoError(t, os.Mkdir(filepath.Join(f.root, "damaged"), 0o750))
	before := len(logs.warnEntries())

	assert.Equal(t, "OK", applyRequired(t, ex, req).Status)
	assert.Equal(t, int32(1), f.fetches.Load())
	assert.Contains(t, warnings(logs)[before:], "Installed module discovery reported errors")
}

// The failure of a module and the failures of its resources are one list in the report.
func TestApplyConfiguration_FailedModuleAndItsResourceAreOneEntry(t *testing.T) {
	f := newRMFixture(t)
	ex := newRMExecutor(t, stewardtypes.ModuleTrustModeController, f.installer(stewardtypes.ModuleTrustModeController))
	req := stewardtypes.RequiredModule{Name: "acme-corp/widget", Version: "1.0.0"}
	want := "required module acme-corp/widget@1.0.0 could not be installed: " + install.ErrFetchFailed.Error()

	report, err := ex.ApplyConfiguration(context.Background(), rmConfig(t, filepath.Join(t.TempDir(), "sibling"), "widget", req), "v1")
	require.NoError(t, err)
	m := report.Modules["widget"]
	assert.Equal(t, "ERROR", m.Status)
	assert.Equal(t, "Applied 0/1 resources (1 errors)", m.Message)
	assert.Equal(t, []string{want, "uses-module: " + want}, m.Details["errors"])
	require.Len(t, report.ApplyOutcomes, 2)
	assert.Equal(t, "failed", report.ApplyOutcomes[0].Status)
	assert.Equal(t, want, report.ApplyOutcomes[0].Error)
}
