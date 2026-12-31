// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/cmd/steward/service"
	"github.com/cfgis/cfgms/features/steward/client"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/removal"
	"github.com/cfgis/cfgms/features/steward/removaljob"
	"github.com/cfgis/cfgms/pkg/atomicfile"
	"github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
)

// noOSJob is a removaljob.Job that registers nothing with the OS of the test
// host and records what was asked of it.
type noOSJob struct{ calls *[]string }

func (j noOSJob) call(name string) error {
	*j.calls = append(*j.calls, name)
	return nil
}
func (j noOSJob) Available() error               { return nil }
func (j noOSJob) Register(context.Context) error { return j.call("register") }
func (j noOSJob) Start(context.Context) error    { return j.call("start") }
func (j noOSJob) Stop(context.Context) error     { return j.call("stop") }
func (j noOSJob) Unregister(context.Context) error {
	return j.call("unregister")
}

// useTempRemovalJob points the removal job at a temporary folder that exists
// and at a job that records its calls.
func useTempRemovalJob(t *testing.T) (folder string, calls *[]string) {
	t.Helper()
	folder = filepath.Join(t.TempDir(), "removal")
	require.NoError(t, os.Mkdir(folder, 0o700))
	calls = new([]string)
	oldFolder, oldJob := removalJobFolder, removalJob
	t.Cleanup(func() { removalJobFolder, removalJob = oldFolder, oldJob })
	removalJobFolder = folder
	removalJob = func(string) removaljob.Job { return noOSJob{calls} }
	return folder, calls
}

func TestAgentRemovalCommand_RegisteredHiddenNoFlagsNoArgs(t *testing.T) {
	cmd, _, err := buildRootCommand().Find([]string{removaljob.Subcommand})
	require.NoError(t, err)
	assert.Equal(t, "agent-removal", cmd.Name())
	assert.True(t, cmd.Hidden)
	assert.False(t, cmd.HasLocalFlags())
	assert.Error(t, cmd.Args(cmd, []string{"x"}))
}

func TestAgentRemovalCommand_WithoutAMarkerRemovesOnlyItsOwnRegistration(t *testing.T) {
	folder, calls := useTempRemovalJob(t)
	root := buildRootCommand()
	root.SetArgs([]string{removaljob.Subcommand})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)

	require.NoError(t, root.ExecuteContext(context.Background()))

	assert.Equal(t, []string{"unregister"}, *calls)
	// Windows cannot delete the running program's folder here; it has none.
	assert.NoFileExists(t, filepath.Join(folder, "removal.json"))
}

func TestCommandExitStatus_RemovalJob(t *testing.T) {
	assert.Equal(t, 1, commandExitStatus(errors.New("boom")))
	assert.Equal(t, 1, commandExitStatusOn("darwin", errors.New("boom")))
}

// launchd restarts a failed job every minute without a limit, so no error of
// the job may end with another status than 0 there.
func TestCommandExitStatus_EveryErrorOfTheRemovalJob(t *testing.T) {
	// A folder where a file of the job belongs can be neither read nor locked.
	for name, spoil := range map[string]func(t *testing.T, folder string){
		"the marker is not read": func(t *testing.T, folder string) {
			require.NoError(t, os.Mkdir(filepath.Join(folder, "removal.json"), 0o700))
		},
		"the lock is not taken": func(t *testing.T, folder string) {
			marker := fmt.Sprintf(`{"version":1,"execution_id":"e","controller_url":"https://c","cert_store_dir":%q,`+
				`"steward_id":"s","accepted_at":"2026-01-01T00:00:00Z","state":"accepted"}`, t.TempDir())
			require.NoError(t, os.WriteFile(filepath.Join(folder, "removal.json"), []byte(marker), 0o600))
			require.NoError(t, os.Mkdir(filepath.Join(folder, "job.lock"), 0o700))
		},
	} {
		t.Run(name, func(t *testing.T) {
			folder, _ := useTempRemovalJob(t)
			spoil(t, folder)
			root := buildRootCommand()
			root.SetArgs([]string{removaljob.Subcommand})
			root.SetOut(io.Discard)
			root.SetErr(io.Discard)

			err := root.ExecuteContext(context.Background())

			require.Error(t, err)
			assert.Equal(t, 0, commandExitStatusOn("darwin", err))
			assert.Equal(t, 1, commandExitStatusOn("linux", err))
		})
	}
}

// An MSI deletes the service before the uninstall step of the removal does.
func TestJobRemovalSaysAtOnceThatTheServiceIsAbsent(t *testing.T) {
	for name, tc := range map[string]struct {
		absentFromStart bool
		fails           string
		want            []string
	}{
		"deleted by the MSI":                 {want: []string{"status", "uninstall"}},
		"deleted by an MSI that then failed": {fails: "msi", want: []string{"status"}},
		"absent from the start":              {absentFromStart: true, fails: "data", want: []string{"status", "status"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRemovalRun(t)
			if tc.absentFromStart {
				r.state = service.ServiceStatus{}
			}
			if tc.fails != "" {
				r.fail[tc.fails] = errors.New("boom")
			}
			r.f.engine.Things[removal.ThingMSI] = removal.Thing{Remove: func() error {
				r.state = service.ServiceStatus{}
				return r.call("msi")
			}}
			told := []string{}

			_, _ = jobRemoval(func() (fullRemoval, error) { return r.f, nil })(func() {
				told = append(told, r.calls[len(r.calls)-1])
			}, func(_ []string, failed error) error { return failed })

			assert.Equal(t, tc.want, told)
		})
	}
}

func TestJobRemovalRunsTheFullRemoval(t *testing.T) {
	r := newRemovalRun(t)
	remove := jobRemoval(func() (fullRemoval, error) { return r.f, nil })

	_, err := remove(func() {}, func(_ []string, failed error) error {
		require.NoError(t, failed)
		return r.call("hook")
	})

	require.NoError(t, err)
	// The job also looks for the service after the installer's custom action.
	assert.Equal(t, slices.Insert(slices.Clone(fullOrder), slices.Index(fullOrder, "uninstall"), "status"), r.calls)
	assert.Empty(t, r.left())
}

func TestJobRemovalGivesTheHookTheFailureAndKeepsTheIdentity(t *testing.T) {
	r := newRemovalRun(t)
	r.fail["uninstall"] = errors.New("boom")
	var told error

	_, err := jobRemoval(func() (fullRemoval, error) { return r.f, nil })(func() {}, func(_ []string, failed error) error {
		told = failed
		return nil
	})

	require.ErrorContains(t, err, "boom")
	assert.Equal(t, err, told)
	assert.Contains(t, r.left(), "identity")
}

func TestJobRemovalSaysAtOnceThatTheServiceIsUninstalled(t *testing.T) {
	for name, fails := range map[string]bool{"removed": false, "not removed": true} {
		t.Run(name, func(t *testing.T) {
			r := newRemovalRun(t)
			if fails {
				r.fail["uninstall"] = errors.New("boom")
			}
			told := []string{}

			_, _ = jobRemoval(func() (fullRemoval, error) { return r.f, nil })(func() {
				told = append(told, r.calls[len(r.calls)-1])
			}, func([]string, error) error { return nil })

			if fails {
				assert.Empty(t, told)
				return
			}
			assert.Equal(t, []string{"uninstall"}, told)
		})
	}
}

func TestJobRemovalWithoutARemovalFails(t *testing.T) {
	_, err := jobRemoval(func() (fullRemoval, error) { return fullRemoval{}, errors.New("boom") })(func() {}, nil)
	require.ErrorContains(t, err, "boom")

	_, err = jobFullRemoval(t.TempDir())
	require.ErrorContains(t, err, "marker")
}

func TestStewardHomeIsTheOneOfTheIdentityFolder(t *testing.T) {
	const dir = "/Users/agent/Library/Application Support/cfgms/steward/certs"
	in := removal.Input{GOOS: "darwin", MacHomes: []string{"/var/root"}}

	assert.Equal(t, []string{"/var/root", "/Users/agent"}, withStewardHome(in, dir).MacHomes)
	assert.Equal(t, []string{"/var/root"}, withStewardHome(in, "/elsewhere/certs").MacHomes)
	in.GOOS = "linux"
	assert.Equal(t, []string{"/var/root"}, withStewardHome(in, dir).MacHomes)
}

func TestRemovalCheck(t *testing.T) {
	yes, no := func() bool { return true }, func() bool { return false }
	installed := func(is bool) func() (*service.ServiceStatus, error) {
		return func() (*service.ServiceStatus, error) { return &service.ServiceStatus{Installed: is}, nil }
	}
	passes := func() error { return nil }
	broken := func() (*service.ServiceStatus, error) { return nil, errors.New("boom") }

	require.NoError(t, removalCheck(yes, installed(true), passes)())
	require.ErrorContains(t, removalCheck(no, installed(true), passes)(), "root")
	require.ErrorContains(t, removalCheck(yes, installed(false), passes)(), "not installed as a service")
	require.ErrorContains(t, removalCheck(yes, broken, passes)(), "boom")
	require.ErrorContains(t, removalCheck(yes, installed(true), func() error { return errors.New("a link") })(), "a link")
}

func TestByHandRemovalAndTheRemovalJob(t *testing.T) {
	t.Run("refused while a job runs, nothing changed", func(t *testing.T) {
		folder, calls := useTempRemovalJob(t)
		unlock, err := atomicfile.LockFile(context.Background(), filepath.Join(folder, "job.lock"))
		require.NoError(t, err)
		defer unlock()
		r := newRemovalRun(t)
		r.f.withdrawJob = withdrawRemovalJob

		require.ErrorIs(t, r.f.run(nil), removaljob.ErrRemovalRunning)

		assert.Equal(t, []string{"status"}, r.calls)
		assert.Len(t, r.left(), 3)
		assert.Empty(t, *calls)
		assert.DirExists(t, folder)
	})
	t.Run("removes what a job left", func(t *testing.T) {
		folder, calls := useTempRemovalJob(t)
		require.NoError(t, os.WriteFile(filepath.Join(folder, "removal.json"), []byte("{}"), 0o600))
		r := newRemovalRun(t)
		r.f.withdrawJob = withdrawRemovalJob

		require.NoError(t, r.f.run(nil))

		assert.Equal(t, []string{"stop", "unregister"}, *calls)
		assert.NoDirExists(t, folder)
	})
}

func TestOnlyPurgeAllLooksAtTheRemovalJob(t *testing.T) {
	folder, calls := useTempRemovalJob(t)
	for _, purge := range []bool{false, true} {
		svc := &uninstallRecorder{}
		require.NoError(t, uninstallWith(svc, "exe", purge, false))
		assert.Equal(t, []bool{purge}, svc.purged)
	}
	assert.Empty(t, *calls)
	assert.DirExists(t, folder)
}

// uninstallRecorder is a service.Manager of which only Uninstall is called.
type uninstallRecorder struct {
	service.Manager
	purged []bool
}

func (u *uninstallRecorder) Uninstall(purge bool) error {
	u.purged = append(u.purged, purge)
	return nil
}

// reportServer is an HTTPS server with a certificate of mgr's CA that demands a
// client certificate of the same CA.
func reportServer(t *testing.T, mgr *cert.Manager, serverCert *cert.Certificate) (url string, caPEM []byte, got *atomic.Int32) {
	t.Helper()
	caPEM, err := mgr.GetCACertificate()
	require.NoError(t, err)
	tlsConfig, err := cert.CreateServerTLSConfig(serverCert.CertificatePEM, serverCert.PrivateKeyPEM, caPEM, tls.VersionTLS13)
	require.NoError(t, err)
	tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
	got = new(atomic.Int32)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		report, err := stewardremoval.Decode(r.Body)
		if err == nil && r.URL.Path == stewardremoval.ReportPath && r.TLS.PeerCertificates[0].Subject.CommonName == roStewardID {
			got.Add(1)
			assert.Equal(t, "exec-1", report.ExecutionID)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	srv.TLS = tlsConfig
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL, caPEM, got
}

// storedStewardIdentity is the identity folder of a steward enrolled with the
// CA of mgr.
func storedStewardIdentity(t *testing.T, mgr *cert.Manager, caPEM []byte, mode TrustSource) string {
	t.Helper()
	clientCert := issueStewardCert(t, mgr, &cert.ClientCertConfig{CommonName: roStewardID, ClientID: roStewardID, ValidityDays: 30})
	dir := t.TempDir()
	seedPooledCA(t, dir)
	require.NotNil(t, buildClientCertManagerAtPath(dir, string(clientCert.CertificatePEM), string(clientCert.PrivateKeyPEM), "", logging.NewNoopLogger()))
	require.NoError(t, saveIdentity(dir, StewardIdentity{
		StewardID: roStewardID, TenantID: "tenant-ro", TransportAddress: "127.0.0.1:1",
		CACertPEM: string(caPEM), TrustMode: trustModeString(mode), CAPinFingerprint: fingerprintOf(t, string(caPEM)),
	}))
	return dir
}

func sendRemovalReport(t *testing.T, certStoreDir, url string) error {
	t.Helper()
	return sendRemovalReportWith(t, removaljob.Marker{CertStoreDir: certStoreDir, ControllerURL: url})
}

func sendRemovalReportWith(t *testing.T, marker removaljob.Marker) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return removalReport(logging.NewNoopLogger())(ctx, marker,
		stewardremoval.Report{ExecutionID: "exec-1", Outcome: stewardremoval.OutcomeFinished})
}

// useInstallerCA makes pem the installer CA file; empty means there is none.
func useInstallerCA(t *testing.T, pem []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "controller-ca.crt")
	if pem != nil {
		require.NoError(t, os.WriteFile(path, pem, 0o600))
	}
	t.Setenv("CFGMS_HTTP_CA_CERT_PATH", "")
	old := platformCACertPath
	t.Cleanup(func() { platformCACertPath = old })
	platformCACertPath = func() string { return path }
}

func TestRemovalReport(t *testing.T) {
	mgr, serverCert := newPooledCA(t)
	url, caPEM, got := reportServer(t, mgr, serverCert)

	for name, mode := range map[string]TrustSource{"normal": trustSourceCompileBaked, "install-pinned": trustSourceInstallPinned} {
		t.Run(name, func(t *testing.T) {
			useInstallerCA(t, caPEM)
			before := got.Load()

			require.NoError(t, sendRemovalReport(t, storedStewardIdentity(t, mgr, caPEM, mode), url))

			assert.Equal(t, before+1, got.Load())
		})
	}
	t.Run("a server of another CA", func(t *testing.T) {
		useInstallerCA(t, nil)
		otherMgr, otherCert := newPooledCA(t)
		otherURL, otherCA, otherGot := reportServer(t, otherMgr, otherCert)
		require.NotEqual(t, caPEM, otherCA)

		err := sendRemovalReport(t, storedStewardIdentity(t, mgr, caPEM, trustSourceCompileBaked), otherURL)

		require.ErrorContains(t, err, "certificate")
		assert.NotErrorIs(t, err, stewardremoval.ErrRefused)
		assert.Zero(t, otherGot.Load())
	})
	t.Run("install-pinned without the installer CA is tried again", func(t *testing.T) {
		useInstallerCA(t, nil)
		before := got.Load()

		err := sendRemovalReport(t, storedStewardIdentity(t, mgr, caPEM, trustSourceInstallPinned), url)

		require.Error(t, err)
		assert.NotErrorIs(t, err, stewardremoval.ErrRefused)
		assert.Equal(t, before, got.Load())
	})
	t.Run("the installer CA that the marker names", func(t *testing.T) {
		useInstallerCA(t, nil)
		named := filepath.Join(t.TempDir(), "named-ca.crt")
		require.NoError(t, os.WriteFile(named, caPEM, 0o600))
		before := got.Load()

		require.NoError(t, sendRemovalReportWith(t, removaljob.Marker{
			CertStoreDir: storedStewardIdentity(t, mgr, caPEM, trustSourceInstallPinned), ControllerURL: url, InstallerCA: named,
		}))

		assert.Equal(t, before+1, got.Load())
	})
	// A locked steward connects through the installer CA when the CA of its
	// identity no longer verifies; its report goes the same way.
	t.Run("a broken CA of the identity and the installer CA", func(t *testing.T) {
		useInstallerCA(t, caPEM)
		dir := storedStewardIdentity(t, mgr, caPEM, trustSourceInstallPinned)
		id, err := loadIdentity(dir)
		require.NoError(t, err)
		id.CACertPEM = "broken"
		require.NoError(t, saveIdentity(dir, *id))
		before := got.Load()

		require.NoError(t, sendRemovalReport(t, dir, url))

		assert.Equal(t, before+1, got.Load())
	})
	t.Run("the identity is gone", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "certs")

		require.ErrorIs(t, sendRemovalReport(t, dir, url), stewardremoval.ErrRefused)

		assert.NoDirExists(t, dir, "nothing is created where the identity was")
	})
	t.Run("an identity that cannot be read is tried again", func(t *testing.T) {
		dir := t.TempDir()
		// A folder where the identity file belongs: it is there and does not read.
		require.NoError(t, os.Mkdir(filepath.Join(dir, identityFileName), 0o700))

		err := sendRemovalReport(t, dir, url)

		require.Error(t, err)
		assert.NotErrorIs(t, err, stewardremoval.ErrRefused)
	})
}

// stateManager is a service.Manager of which only the two questions of the
// removal check are asked.
type stateManager struct {
	service.Manager
	elevated, installed bool
}

func (s stateManager) IsElevated() bool { return s.elevated }

func (s stateManager) Status() (*service.ServiceStatus, error) {
	return &service.ServiceStatus{Installed: s.installed}, nil
}

// useFootprintRoot puts the footprint that a removal is checked against below a
// temporary folder.
func useFootprintRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	old := removalInput
	t.Cleanup(func() { removalInput = old })
	removalInput = func() removal.Input {
		return removal.Input{
			GOOS: runtime.GOOS, Root: root, ProgramData: `C:\ProgramData`,
			ProgramFiles: `C:\Program Files`, SystemRoot: `C:\Windows`,
		}
	}
	return root
}

func agentRemover(t *testing.T, certStoreDir string) *removaljob.Starter {
	t.Helper()
	starter, ok := newAgentRemover("https://controller.example", certStoreDir, logging.NewNoopLogger()).(*removaljob.Starter)
	require.True(t, ok)
	return starter
}

func TestARemovalThatCouldNotBeReportedDoesNotStart(t *testing.T) {
	mgr, _ := newPooledCA(t)
	caPEM, err := mgr.GetCACertificate()
	require.NoError(t, err)
	useServiceManager(t, stateManager{elevated: true, installed: true})
	useFootprintRoot(t)

	useInstallerCA(t, nil)
	require.ErrorContains(t, agentRemover(t, t.TempDir()).Check(), "could not be reported")
	require.ErrorContains(t, agentRemover(t, storedStewardIdentity(t, mgr, caPEM, trustSourceInstallPinned)).Check(),
		"could not be reported")

	useInstallerCA(t, caPEM)
	require.NoError(t, agentRemover(t, storedStewardIdentity(t, mgr, caPEM, trustSourceInstallPinned)).Check())
}

// The job does not have the environment of the steward service, so the path of
// the installer CA goes into the marker.
func TestRemoverResolvesTheInstallerCA(t *testing.T) {
	useInstallerCA(t, nil)
	path := filepath.Join(t.TempDir(), "env-ca.crt")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
	t.Setenv("CFGMS_HTTP_CA_CERT_PATH", path)

	assert.Equal(t, path, agentRemover(t, t.TempDir()).InstallerCAPath)
}

// declaresRemoval reports whether the client connected to srv declared remote
// removal.
func declaresRemoval(t *testing.T, srv *roServer) {
	t.Helper()
	require.Eventually(t, func() bool {
		conn, ok := srv.reg.Get(roStewardID)
		if !ok {
			return false
		}
		select {
		case <-conn.CapabilitiesSettled():
		default:
			return false
		}
		for _, f := range conn.CapabilitySnapshot().Features {
			if f == cpTypes.FeatureRemoteRemoval {
				return true
			}
		}
		return false
	}, 30*time.Second, 20*time.Millisecond)
}

func disconnectAtEnd(t *testing.T, tc *client.TransportClient) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tc.Disconnect(ctx)
	})
}

func TestRemover_TheLockedLinkDeclaresRemoteRemoval(t *testing.T) {
	f := newROFixture(t, trustSourceCompileBaked)
	connectRO(t, f, trustSourceCompileBaked)

	declaresRemoval(t, f.srv)
}

func TestRemover_TheStoredIdentityClientDeclaresRemoteRemoval(t *testing.T) {
	f := newROFixture(t, trustSourceCompileBaked)
	certMgr, err := loadReportOnlyCertManager(f.dir)
	require.NoError(t, err)
	logger := logging.NewNoopLogger()
	dials := storedIdentityDialer{certStoreDir: f.dir, certMgr: certMgr, runtimeCfg: stewardconfig.StewardConfig{},
		dnaAdapter: newDNACollectorAdapter(logger, nil), logger: logger}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)

	tc, err := dials.connect(ctx, &f.id, f.srv.addr)

	require.NoError(t, err)
	disconnectAtEnd(t, tc)
	declaresRemoval(t, f.srv)
}

func TestRemover_TheRegisteredClientDeclaresRemoteRemoval(t *testing.T) {
	ciReportOnFailure(t)
	srv := newROServer(t)
	clientCert := issueStewardCert(t, srv.mgr, &cert.ClientCertConfig{CommonName: roStewardID, ClientID: roStewardID, ValidityDays: 30})
	serverCert, err := srv.mgr.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, IPAddresses: []string{"127.0.0.1"}, ValidityDays: 30,
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	tc, err := connectWithApprovedRegistration(ctx, approvedRegistration{
		StewardID: roStewardID, TenantID: "tenant-ro", TransportAddress: srv.addr,
		ClientCert: string(clientCert.CertificatePEM), ClientKey: string(clientCert.PrivateKeyPEM),
		CACert: srv.caPEM, ServerCert: string(serverCert.CertificatePEM),
	}, t.TempDir(), "tok", "", trustSourceCompileBaked, "", "",
		stewardconfig.StewardConfig{}, false, logging.NewLogger("error"))

	require.NoError(t, err)
	disconnectAtEnd(t, tc)
	declaresRemoval(t, srv)
}

func TestRemoverCarriesTheStewardsAddressAndIdentityFolder(t *testing.T) {
	remover, ok := newAgentRemover("https://controller.example", "/var/lib/certs", logging.NewNoopLogger()).(*removaljob.Starter)
	require.True(t, ok)

	assert.Equal(t, removaljob.DefaultFolder(), remover.Folder)
	assert.Equal(t, "https://controller.example", remover.ControllerURL)
	assert.Equal(t, "/var/lib/certs", remover.CertStoreDir)
	assert.FileExists(t, remover.Exe)
	require.NotNil(t, remover.Check)
}

// installRecorder is a service.Manager that stands where the OS service manager
// does: only IsElevated and Install are called.
type installRecorder struct {
	service.Manager
	installed []string
	onInstall func()
}

func (i *installRecorder) IsElevated() bool { return true }

func (i *installRecorder) Install(token, _, _, _ string) error {
	i.installed = append(i.installed, token)
	if i.onInstall != nil {
		i.onInstall()
	}
	return nil
}

func useServiceManager(t *testing.T, mgr service.Manager) {
	t.Helper()
	old := newServiceManager
	t.Cleanup(func() { newServiceManager = old })
	newServiceManager = func(string) service.Manager { return mgr }
}

func TestInstallAndTheRemovalJob(t *testing.T) {
	t.Run("refused while a job runs, nothing changed", func(t *testing.T) {
		folder, calls := useTempRemovalJob(t)
		unlock, err := atomicfile.LockFile(context.Background(), filepath.Join(folder, "job.lock"))
		require.NoError(t, err)
		defer unlock()
		mgr := &installRecorder{}
		useServiceManager(t, mgr)

		err = installWithToken("tok_test_abc123", "", "", "")

		require.ErrorIs(t, err, removaljob.ErrRemovalRunning)
		assert.ErrorContains(t, err, "install again")
		assert.Empty(t, mgr.installed)
		assert.Empty(t, *calls)
		assert.DirExists(t, folder)
	})
	t.Run("removes what a job left, then installs", func(t *testing.T) {
		folder, calls := useTempRemovalJob(t)
		require.NoError(t, os.WriteFile(filepath.Join(folder, "removal.json"), []byte("{}"), 0o600))
		mgr := &installRecorder{}
		mgr.onInstall = func() {
			assert.NoDirExists(t, folder, "before the install")
			assert.Equal(t, []string{"stop", "unregister"}, *calls)
		}
		useServiceManager(t, mgr)

		require.NoError(t, installWithToken("tok_test_abc123", "", "", ""))

		assert.Equal(t, []string{"tok_test_abc123"}, mgr.installed)
	})
}

func TestJobIdentityRemovalRunsOnlyTheIdentityStage(t *testing.T) {
	r := newRemovalRun(t)

	require.NoError(t, jobIdentityRemoval(func() (fullRemoval, error) { return r.f, nil })())

	assert.Equal(t, []string{"identity"}, r.calls)
	assert.Equal(t, []string{"data", "program"}, r.left())
	require.ErrorContains(t, jobIdentityRemoval(func() (fullRemoval, error) { return fullRemoval{}, errors.New("boom") })(), "boom")
}

// A job that runs again finds the service stopped by the run before it, and
// must not leave it stopped when it fails.
func TestJobRemovalStartsAnInstalledServiceAfterAFailure(t *testing.T) {
	for _, step := range []string{"data", "uninstall", "program"} {
		t.Run(step, func(t *testing.T) {
			r := newRemovalRun(t)
			r.state = service.ServiceStatus{Installed: true, Running: false}
			r.fail[step] = errors.New("boom")

			_, err := jobRemoval(func() (fullRemoval, error) { return r.f, nil })(func() {}, func(_ []string, failed error) error {
				return failed
			})

			require.ErrorContains(t, err, "boom")
			assert.Contains(t, r.calls, "start")
		})
	}
	t.Run("not when the service is gone", func(t *testing.T) {
		r := newRemovalRun(t)
		r.state = service.ServiceStatus{}
		r.fail["program"] = errors.New("boom")

		_, err := jobRemoval(func() (fullRemoval, error) { return r.f, nil })(func() {}, func(_ []string, failed error) error {
			return failed
		})

		require.ErrorContains(t, err, "boom")
		assert.NotContains(t, r.calls, "start")
	})
	t.Run("a failed start is part of the error", func(t *testing.T) {
		r := newRemovalRun(t)
		r.state = service.ServiceStatus{Installed: true}
		r.fail["data"], r.fail["start"] = errors.New("boom"), errors.New("no start")

		_, err := jobRemoval(func() (fullRemoval, error) { return r.f, nil })(func() {}, func(_ []string, failed error) error {
			return failed
		})

		require.ErrorContains(t, err, "boom")
		require.ErrorContains(t, err, "no start")
	})
	t.Run("the command by hand keeps a stopped service stopped", func(t *testing.T) {
		r := newRemovalRun(t)
		r.state = service.ServiceStatus{Installed: true}
		r.fail["data"] = errors.New("boom")

		require.Error(t, r.f.run(nil))

		assert.NotContains(t, r.calls, "start")
	})
}

// The command by hand removes what a job left and refuses while one runs.
func TestByHandRemovalIncludesTheRemovalJob(t *testing.T) {
	_, calls := useTempRemovalJob(t)
	useFootprintRoot(t)

	f, _ := byHandRemoval(stateManager{})

	assert.True(t, slices.ContainsFunc(f.engine.Footprint.Entries, func(e removal.Entry) bool {
		return strings.EqualFold(filepath.Base(e.Path()), filepath.Base(removaljob.DefaultFolder()))
	}), "the job's folder is part of the footprint")
	require.NotNil(t, f.withdrawJob)
	require.NoError(t, f.withdrawJob())
	assert.Equal(t, []string{"stop", "unregister"}, *calls)
}

// What newAgentRemover checks before anything changes: the rights, the installed
// service and what the removal would refuse.
func TestRemoverChecksTheDevice(t *testing.T) {
	mgr, _ := newPooledCA(t)
	caPEM, err := mgr.GetCACertificate()
	require.NoError(t, err)
	useInstallerCA(t, caPEM)
	root := useFootprintRoot(t)
	dir := storedStewardIdentity(t, mgr, caPEM, trustSourceCompileBaked)
	check := func(m stateManager) error {
		useServiceManager(t, m)
		return agentRemover(t, dir).Check()
	}

	require.NoError(t, check(stateManager{elevated: true, installed: true}))
	require.ErrorContains(t, check(stateManager{installed: true}), "root or an administrator")
	require.ErrorContains(t, check(stateManager{elevated: true}), "not installed as a service")

	// A key that the acme module issued, in the state folder of each OS.
	for _, state := range []string{"var/lib/cfgms", "Library/Application Support/cfgms", "ProgramData/cfgms"} {
		key := filepath.Join(root, filepath.FromSlash(state), "acme", "certificates", "example.test", "key.pem")
		require.NoError(t, os.MkdirAll(filepath.Dir(key), 0o700))
		require.NoError(t, os.WriteFile(key, []byte("x"), 0o600))
	}
	require.ErrorContains(t, check(stateManager{elevated: true, installed: true}), "the acme module issued")
}
