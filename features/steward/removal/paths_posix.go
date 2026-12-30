// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package removal

import (
	"path"
	"regexp"
)

// sharedTemp is the temp folder every local user can write to; it is also the
// home of a macOS steward that launchd starts without HOME.
const sharedTemp = "/tmp"

// The patterns of temp files in shared folders.
const (
	tempPattern     = `^cfgms-(run|script)-`
	relayPattern    = `^cfgms-[A-Za-z0-9_-]*-[0-9]+$`
	incomingPattern = `^\.cfgms-launcher\.incoming(\.tmp-.*)?$`
)

func (b *builder) linux() {
	b.posixCommon()
	b.units("/etc", "systemd/system", []string{
		"cfgms-steward.service", "cfgms-launcher-guard.service",
		"multi-user.target.wants/cfgms-steward.service",
		"multi-user.target.wants/cfgms-launcher-guard.service",
	}, `^(\.cfgms-steward\.service\..*\.tmp|\.cfgms-launcher-guard-.*)$`)
	// Copies the seed volume of a provisioned VM leaves (features/modules/hyperv).
	b.add(KindFile, StageProgram, "/opt", "cfgms-steward", "cfgms-steward-launcher")
	b.add(KindFile, StageData, sharedTemp, "cfgms-steward.deb")
	b.addUserStaging("/var/lib", "cfgms-script-helpers")
	b.add(KindFile, StageIdentity, "/root", ".cfgms-regtoken")

	b.identityDir("/var/lib", "cfgms/steward/certs")
	b.add(KindTree, StageIdentity, "/var/lib", "cfgms/steward")
	b.stewardSecrets("/var/lib", "cfgms/secrets")
	b.acmeFolder("/var/lib", "cfgms")
	b.issuedCerts("/var/lib", "cfgms")
	b.whole(StageIdentity, "/var/lib", "cfgms")
	b.whole(StageIdentity, "/var/log", "cfgms")
	b.add(KindEmptyDir, StageIdentity, "/var/lib", "cfgms")

	if !b.in.ControllerInstalled {
		b.thing(ThingServiceAccount, "service account "+serviceAccount, StageIdentity)
	}
}

func (b *builder) darwin() {
	b.posixCommon()
	b.units("/Library/LaunchDaemons", ".", []string{
		"com.cfgms.steward.plist", "com.cfgms.launcher-guard.plist",
	}, `^(\.com\.cfgms\.steward\.plist\..*\.tmp|\.cfgms-launcher-guard-.*)$`)

	const support = "/Library/Application Support"
	b.addUserStaging(support, "cfgms-script-helpers")
	b.add(KindTree, StageData, support, "cfgms/osquery")
	// Where the acme module of a steward without HOME writes: launchd starts it in /.
	b.acmeFolder(support, "cfgms")
	b.issuedCerts(support, "cfgms")
	b.issuedCerts("/var/lib", "cfgms")
	b.add(KindTree, StageData, "/var/lib", "cfgms/staging")
	b.add(KindFile, StageIdentity, "/var/log", "cfgms-steward.log")
	b.add(KindFile, StageIdentity, support, "cfgms/steward-deploy.plist")
	b.add(KindTree, StageIdentity, "/usr/local", "var/log/cfgms")
	b.whole(StageIdentity, support, "cfgms")
	b.whole(StageIdentity, "/var/lib", "cfgms")
	b.add(KindEmptyDir, StageIdentity, support, "cfgms")
	b.add(KindEmptyDir, StageIdentity, "/var/lib", "cfgms")
	for _, home := range b.in.MacHomes {
		b.macHome(home)
	}
	b.thing(ThingPkgReceipt, "installer receipt "+pkgID, StageIdentity)
}

// macHome adds the steward folders under a home; the folder above them also
// holds the cfg CLI's files and goes only when empty.
func (b *builder) macHome(home string) {
	const cfgms = "Library/Application Support/cfgms"
	if home != sharedTemp {
		// The key files in /tmp go with the folder: a user may have put links there.
		b.identityDir(home, cfgms+"/steward/certs")
		b.acmeFolder(home, cfgms)
		b.issuedCerts(home, cfgms)
	}
	b.add(KindTree, StageIdentity, home, cfgms+"/steward")
	b.stewardSecrets(home, cfgms+"/secrets")
	b.add(KindEmptyDir, StageIdentity, home, cfgms)
}

// posixCommon adds what Linux and macOS share.
func (b *builder) posixCommon() {
	const bin = "/usr/local/bin"
	for _, name := range []string{"cfgms-launcher", "cfgms-steward"} {
		b.add(KindFile, StageProgram, bin, name, name+".tmp")
	}
	b.matching(StageProgram, bin, ".", incomingPattern)

	b.whole(StageProgram, "/opt", "cfgms")
	b.whole(StageProgram, "/usr/local/lib", "cfgms")
	if b.in.ControllerInstalled {
		b.launcherRoot("/opt", "cfgms")
		b.add(KindTree, StageProgram, "/usr/local/lib", "cfgms/modules")
		b.add(KindEmptyDir, StageProgram, "/usr/local/lib", "cfgms")
	}

	b.matching(StageData, sharedTemp, ".", tempPattern)
	// Folders of the script API relay (script_relay/relay_unix.go). Other CFGMS
	// programs name temp folders alike, so what is in them decides.
	b.put(Entry{Base: sharedTemp, Rel: ".", Kind: KindMatching, Stage: StageData,
		Names: regexp.MustCompile(relayPattern), Holding: "api.sock"})
	b.add(KindTree, StageData, sharedTemp, "cfgms")

	b.matching(StageProgram, "/etc", "cfgms", `^\.controller-ca\.crt\..*\.tmp$`)
	b.matching(StageIdentity, "/etc", "cfgms", `^\.registration-token\..*\.tmp$`)
	b.add(KindFile, StageIdentity, "/etc", "cfgms/controller-ca.crt", "cfgms/registration-token")
	b.add(KindEmptyDir, StageIdentity, "/etc", "cfgms")
}

// units adds the service definitions in the folder dir and the temp files of
// their rewrites.
func (b *builder) units(base, dir string, names []string, temps string) {
	for _, name := range names {
		b.add(KindFile, StageProgram, base, path.Join(dir, name))
	}
	b.matching(StageProgram, base, dir, temps)
}
