package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// unprivilegedID is the uid and gid the harness runs as when the log
// directory gives it no better owner (the distroless "nonroot" id).
const unprivilegedID = 65532

// dropTarget is the identity to run as given the log directory's owner: that
// owner, so the per-test logs land owned by the host user who created the
// bind-mounted directory (and can remove them), or unprivilegedID in place of
// root.
func dropTarget(ownerUID, ownerGID int) (uid, gid int) {
	uid, gid = ownerUID, ownerGID
	if uid == 0 {
		return unprivilegedID, unprivilegedID
	}
	if gid == 0 {
		gid = unprivilegedID
	}
	return uid, gid
}

// dropIdentity is dropTarget for logDir's owner, or unprivilegedID when logDir
// is unset or cannot be read.
func dropIdentity(logDir string) (uid, gid int) {
	if logDir == "" {
		return unprivilegedID, unprivilegedID
	}
	info, err := os.Stat(filepath.Clean(logDir))
	if err != nil {
		return unprivilegedID, unprivilegedID
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return unprivilegedID, unprivilegedID
	}
	return dropTarget(int(st.Uid), int(st.Gid))
}

// dropPrivileges switches a harness started as root (the container default)
// to dropIdentity(logDir) before it reads any input, and fails when the switch
// does not take. It first hands logDir's tree to that identity, so the
// harness can write there and the runner can remove what earlier runs, as
// root, left behind. A harness started as any other user is left as it is.
func dropPrivileges(logDir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	uid, gid := dropIdentity(logDir)
	if logDir != "" {
		if err := chownTree(logDir, uid, gid); err != nil {
			return err
		}
	}
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("setgid %d: %w", gid, err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid %d: %w", uid, err)
	}
	if os.Geteuid() != uid || os.Getegid() != gid {
		return fmt.Errorf("still running as %d:%d after dropping to %d:%d", os.Geteuid(), os.Getegid(), uid, gid)
	}
	return nil
}

// chownTree gives root and everything under it to uid:gid. The walk and the
// changes go through os.Root, so they never follow a symlink out of the tree
// (Lchown changes a symlink itself). A missing root is not an error: the
// harness creates it on the first log write.
func chownTree(root string, uid, gid int) error {
	r, err := os.OpenRoot(filepath.Clean(root))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open the log directory: %w", err)
	}
	defer func() { _ = r.Close() }()
	err = fs.WalkDir(r.FS(), ".", func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return r.Lchown(path, uid, gid)
	})
	if err != nil {
		return fmt.Errorf("hand the log directory to %d:%d: %w", uid, gid, err)
	}
	return nil
}
