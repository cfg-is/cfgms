// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTablesThatOpenAnyFileArePinned(t *testing.T) {
	marked := map[string]openedFile{}
	for name, review := range tableReviews {
		if review.Opens != opensNothing {
			marked[name] = review.Opens
			assert.Equal(t, VerdictRisky, review.Verdict, name)
			windows, _ := reviewFor("windows", name)
			if name != "magic" { // no table of Windows
				assert.Equal(t, VerdictClosed, windows.Verdict, name)
			}
		}
	}
	assert.Equal(t, map[string]openedFile{
		"device_file": opensDisk, "device_hash": opensDisk, "device_partitions": opensDisk,
		"magic": opensFile, "yara_file": opensFile, "yara_process": opensFile,
	}, marked)
}

func TestCheckQuery_OpenedFilesThatPass(t *testing.T) {
	for _, query := range []string{
		"SELECT path, count FROM yara_file WHERE path LIKE '/etc/%' AND sigrule = 'rule a { condition: true }'",
		"SELECT count(*), max(count) FROM yara_file WHERE path IN ('/etc/hosts', '/home/devel/x', '/opt/my-dev/x') AND sigrule = 'rule dev { condition: true }'",
		// After LIKE the table takes only regular files.
		"SELECT path, count FROM yara_file WHERE path LIKE '/%/%' AND sigrule = 'rule a { condition: true }'",
		// The way to search for the name of a device file.
		"SELECT path, count FROM yara_file WHERE path LIKE '/home/%' AND sigrule = 'rule a { strings: $a = /\\/dev\\/tcp/ condition: $a }'",
		"SELECT pid, count FROM yara_process WHERE pid = 1 AND sigrule = 'rule a { condition: true }'",
		"SELECT p FROM (SELECT path AS p FROM magic WHERE path = '/etc/hosts')",
		"SELECT * FROM device_partitions WHERE device = '/dev/sda'",
		"SELECT * FROM device_partitions WHERE device IN ('/dev/nvme0n1', '/dev/disk0', '/dev/rdisk1s2', '/dev/mmcblk0p1', '/dev/dm-0', '/dev/md0', '/dev/nbd0', '/dev/mapper/vg-root', '/dev/disk/by-id/ata-x_1')",
		"SELECT filename FROM device_file WHERE device = '/srv/image.dd' AND partition = '1' AND path = '/etc'",
		"SELECT sha1 FROM device_hash WHERE device = '/dev/sda' AND partition = '1' AND inode = 2",
	} {
		_, err := checkOpened("linux", query)
		assert.NoError(t, err, query)
	}
}

func TestCheckQuery_OpenedFilesThatAreRefused(t *testing.T) {
	const device, only, piece, function = "a folder dev or proc", "only table", "one piece", "the function"
	for _, tt := range []struct{ query, want string }{
		{"SELECT count FROM yara_file WHERE path = '/dev/watchdog' AND sigrule = 'rule a { condition: true }'", device},
		{"SELECT count FROM yara_file WHERE path IN ('/etc/hosts', '/dev/watchdog')", device},
		{"SELECT count FROM yara_file WHERE path = '//dev//watchdog'", device},
		{"SELECT count FROM yara_file WHERE path = '/./dev/../dev/watchdog'", device},
		{"SELECT count FROM yara_file WHERE path = 'dev/watchdog'", device},
		{"SELECT count FROM yara_file WHERE path = '/proc/1/root/dev/watchdog'", device},
		{"SELECT count FROM yara_file WHERE path = '/dev/sda'", device},
		{"SELECT count FROM yara_file WHERE path = '/etc/hosts' AND sigrule = 'include \"/dev/watchdog\"'", device},
		{"SELECT count FROM yara_file WHERE path = '/etc/hosts' AND sigrule = 'include \"dev/watchdog\"'", device},
		{"SELECT count FROM yara_process WHERE pid = 1 AND sigrule = 'include \"/dev/watchdog\"'", device},
		{"SELECT data FROM magic WHERE path = '/dev/watchdog'", device},
		{"SELECT data FROM magic WHERE path = '/etc/hosts' AND magic_db_files = '/dev/watchdog'", device},
		{"SELECT * FROM device_partitions WHERE device = '/dev/watchdog'", device},
		{"SELECT * FROM device_partitions WHERE device = '/dev/disk/../watchdog'", device},
		{"SELECT * FROM device_partitions WHERE device = '/dev/disk/by-id/../../watchdog'", device},
		{"SELECT * FROM device_partitions WHERE device = '/dev/sda/../watchdog'", device},
		{"SELECT * FROM device_hash WHERE device = '/proc/1/root/dev/sda'", device},
		{"SELECT * FROM device_partitions WHERE device = '/dev/mapper/control'", device},
		{"SELECT * FROM device_partitions WHERE device = '/dev/loop-control'", device},
		{"SELECT * FROM device_partitions WHERE device = '/dev/nvme-fabrics'", device},
		{"SELECT * FROM device_partitions WHERE device = '/dev/mapper/../watchdog'", device},
		{"SELECT count FROM yara_file WHERE path = '/proc/1/fd/5'", device},
		{"SELECT count FROM yara_process WHERE pid = 1 AND sigrule = 'include \"/proc/1/fd/5\"'", device},
		{"SELECT count FROM yara_file WHERE path = '/de' || 'v/watchdog'", piece},
		{"SELECT count FROM yara_file WHERE path = trim('x/dev/watchdog', 'x')", function},
		{"SELECT count FROM yara_file WHERE path = ltrim('qdev/watchdog', 'q')", function},
		{"SELECT count FROM yara_file WHERE path = substr('/xdev/watchdog', 3)", function},
		{"SELECT count FROM yara_file WHERE path = strftime('/de%%v/watchdog')", function},
		{"SELECT y.count FROM yara_file y JOIN process_open_files f ON y.path = f.path", only},
		{"SELECT count FROM yara_file WHERE path = (SELECT path FROM file WHERE directory = '/etc')", only},
		{"SELECT a.count FROM yara_file a, yara_file b WHERE a.path = b.matches", only},
		{"SELECT data FROM magic WHERE path IN (SELECT name FROM block_devices)", only},
	} {
		_, err := checkOpened("linux", tt.query)
		require.ErrorIs(t, err, ErrQueryRefused, tt.query)
		assert.Contains(t, err.Error(), tt.want, tt.query)
	}
	_, err := checkOpened("linux", "SELECT * FROM device_partitions WHERE device = '/dev/watchdog'")
	assert.True(t, strings.HasSuffix(err.Error(), "except a disk such as /dev/sda"), err.Error())
}
