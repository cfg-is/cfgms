// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package removal

import "path"

// windowsStaging are the folders under %ProgramData%\cfgms that modules and
// collectors stage files in.
var windowsStaging = []string{
	"staging", "dna-staging", "script-staging",
	"hyperv-staging", "hyperv", "choco-staging", "activedirectory-scripts",
}

// windowsUserStaging holds the scripts that run as the logged-in user, who can
// read them.
const windowsUserStaging = "script-user-staging"

func (b *builder) windows() {
	b.f.InstallDir = b.path(b.in.ProgramFiles, "CFGMS")

	b.windowsProgram()
	for _, name := range windowsStaging {
		b.add(KindTree, StageData, b.in.ProgramData, path.Join("cfgms", name))
	}
	b.addUserStaging(b.in.ProgramData, "cfgms/"+windowsUserStaging)
	// SYSTEM's temp folder is one of the two, by Windows version.
	for _, temp := range b.sharedBases() {
		b.matching(StageData, temp, ".", `(?i)^cfgms-(verify|script|run|args|seedop|seedcleanup|moveop|ans)-`)
		b.add(KindFile, StageIdentity, temp, "cfgms-regtoken")
	}

	data := b.in.ProgramData
	b.identityDir(data, "cfgms/steward/certs")
	b.matching(StageProgram, data, "cfgms", `(?i)^\.controller-ca\.crt\..*\.tmp$`)
	b.matching(StageIdentity, data, "cfgms", `(?i)^\.registration-token\..*\.tmp$`)
	b.add(KindFile, StageIdentity, data, "cfgms/controller-ca.crt", "cfgms/registration-token")
	b.add(KindTree, StageIdentity, data, "cfgms/steward")
	b.whole(StageIdentity, data, "cfgms/logs")
	// By default the acme module puts certificates in the Windows certificate store and
	// keeps copies for its renewals in certs. An administrator can name another folder
	// (cert_store_path); keys in it may be in use.
	b.acmeFolder(data, "cfgms")
	b.issuedCerts(data, "cfgms", "certs")
	b.stewardSecrets(data, "cfgms/secrets")
	if !b.in.ControllerInstalled {
		// The admin bundle is the cfg CLI's. A user can hold a file in their staging
		// folder open: what is left of it is a note of the data stage.
		b.put(Entry{Base: data, Rel: "cfgms", Kind: KindTree, Stage: StageIdentity,
			Keep: []string{"admin.bundle.yaml", windowsUserStaging}})
	}
	b.add(KindEmptyDir, StageIdentity, data, "cfgms")

	b.thing(ThingEventLogSource, "event log source "+eventSource, StageIdentity)
	b.thing(ThingTaskFolder, `scheduled task folder \CFGMS`, StageIdentity)
}

func (b *builder) windowsProgram() {
	files := b.in.ProgramFiles
	b.whole(StageProgram, files, "CFGMS")
	if !b.in.ControllerInstalled {
		return
	}
	for _, name := range []string{"cfgms-steward.exe", "cfgms-steward-launcher.exe"} {
		b.add(KindFile, StageProgram, files, "CFGMS/"+name, "CFGMS/"+name+".tmp")
	}
	b.matching(StageProgram, files, "CFGMS", `(?i)^\.cfgms-steward-launcher\.exe\.incoming(\.tmp-.*)?$`)
	b.launcherRoot(files, "CFGMS")
}
