// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build linux || darwin

package scriptrelay

import (
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// The peer rule on Linux and macOS: the connecting process (its process id and
// user id read from the socket, never from the request) must run as the run's
// account (the steward user for a system run, the session user for
// logged_in_user) and must be the script's root process or a descendant of it. The walk goes from the peer up its parent
// chain until it reaches the root. Process ids are reused, so every step is
// also checked against process start times (readProcInfo):
//
//   - the peer must have started no later than the connection was accepted;
//     a later one holds a reused id, not the process that connected;
//   - each parent must have started no later than its child; a later one is a
//     reused id, not the real parent (which has exited);
//   - the process with the root's id must have the root's recorded start
//     time; another is a reused id.
//
// Any failure to read a process refuses the connection.

// procInfo is one process as the ancestry walk sees it: its parent's process
// id and its start time in the platform's unit (Linux: clock ticks since boot;
// macOS: microseconds since the epoch), the unit peerClockNow reads.
type procInfo struct {
	ppid  int
	start uint64
}

// maxAncestryDepth bounds the parent walk.
const maxAncestryDepth = 1024

var (
	errPeerReused     = errors.New("the peer process started after the connection was accepted")
	errAncestorReused = errors.New("a process in the peer's parent chain started after its child")
	errRootReused     = errors.New("the process holding the script's process id is not the script")
	errNotDescendant  = errors.New("the peer process is not in the script's process tree")
	errPeerUID        = errors.New("the peer process does not run as the script's account")
)

// processRoot is the script's root process (its id and start time) and the
// user id every served process must run as.
type processRoot struct {
	pid   int
	start uint64
	uid   int
}

// newProcessRoot records the root process. The executor reports it right after
// starting it and before waiting for it, so the id cannot have been reused yet:
// an exited root stays a zombie until it is waited for. uid is the user id the
// run's processes run as.
func newProcessRoot(p script.StartedProcess, uid int) (*processRoot, error) {
	if p.PID <= 0 {
		return nil, fmt.Errorf("invalid script process id %d", p.PID)
	}
	info, err := readProcInfo(p.PID)
	if err != nil {
		return nil, fmt.Errorf("read the script process: %w", err)
	}
	if uid < 0 {
		return nil, fmt.Errorf("invalid script user id %d", uid)
	}
	return &processRoot{pid: p.PID, start: info.start, uid: uid}, nil
}

// close releases nothing on Linux and macOS.
func (p *processRoot) close() {}

// admits returns nil when the process that opened conn runs as the run's user
// and is the root or one of its descendants.
func (p *processRoot) admits(conn net.Conn, acceptedAt uint64) error {
	pid, uid, err := peerCred(conn)
	if err != nil {
		return err
	}
	if uid != p.uid {
		return errPeerUID
	}
	return checkAncestry(pid, acceptedAt, *p, readProcInfo)
}

// peerCred returns the process id and user id of the process that connected
// conn, recorded by the kernel at connect (peerCredFromFD).
func peerCred(conn net.Conn) (int, int, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return 0, 0, errors.New("the connection has no socket descriptor")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, 0, fmt.Errorf("socket descriptor: %w", err)
	}
	var pid, uid int
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		pid, uid, credErr = peerCredFromFD(int(fd)) // #nosec G115 -- a socket descriptor fits in an int
	}); err != nil {
		return 0, 0, fmt.Errorf("socket descriptor: %w", err)
	}
	if credErr != nil {
		return 0, 0, fmt.Errorf("read the peer credentials: %w", credErr)
	}
	if pid <= 0 {
		return 0, 0, fmt.Errorf("the peer process id is unknown (%d)", pid)
	}
	return pid, uid, nil
}

// checkAncestry walks from peer up its parents, reading each with stat, and
// returns nil when it reaches root with every start time consistent (see the
// rule above). acceptedAt is the peerClockNow reading taken when the
// connection was accepted.
func checkAncestry(peer int, acceptedAt uint64, root processRoot, stat func(pid int) (procInfo, error)) error {
	if peer <= 0 {
		return errNotDescendant
	}
	cur := peer
	info, err := readPeer(cur, acceptedAt, stat)
	if err != nil {
		return err
	}
	for depth := 0; depth < maxAncestryDepth; depth++ {
		if cur == root.pid {
			if info.start != root.start {
				return errRootReused
			}
			return nil
		}
		if info.ppid <= 0 || info.ppid == cur {
			return errNotDescendant
		}
		parent, err := stat(info.ppid)
		if err != nil {
			return fmt.Errorf("read a parent of the peer process: %w", err)
		}
		if parent.start > info.start {
			return errAncestorReused
		}
		cur, info = info.ppid, parent
	}
	return errNotDescendant
}

// readPeer reads the peer process with stat and refuses it when it started
// after acceptedAt, the connection's accept time (a reused process id).
func readPeer(peer int, acceptedAt uint64, stat func(pid int) (procInfo, error)) (procInfo, error) {
	info, err := stat(peer)
	if err != nil {
		return procInfo{}, fmt.Errorf("read the peer process: %w", err)
	}
	if info.start > acceptedAt {
		return procInfo{}, errPeerReused
	}
	return info, nil
}
