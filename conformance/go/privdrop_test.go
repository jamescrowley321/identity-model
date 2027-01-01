package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDropTarget(t *testing.T) {
	cases := map[string]struct {
		uid, gid         int
		wantUID, wantGID int
	}{
		"host user owns the log dir": {uid: 1001, gid: 118, wantUID: 1001, wantGID: 118},
		"root-owned log dir":         {uid: 0, gid: 0, wantUID: unprivilegedID, wantGID: unprivilegedID},
		"root group":                 {uid: 1000, gid: 0, wantUID: 1000, wantGID: unprivilegedID},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			uid, gid := dropTarget(tc.uid, tc.gid)
			if uid != tc.wantUID || gid != tc.wantGID {
				t.Fatalf("dropTarget(%d, %d) = %d, %d, want %d, %d", tc.uid, tc.gid, uid, gid, tc.wantUID, tc.wantGID)
			}
		})
	}
}

func TestDropIdentity(t *testing.T) {
	dir := t.TempDir()
	uid, gid := dropIdentity(dir)
	wantUID, wantGID := dropTarget(os.Getuid(), os.Getgid())
	if uid != wantUID || gid != wantGID {
		t.Fatalf("dropIdentity(owned dir) = %d, %d, want %d, %d", uid, gid, wantUID, wantGID)
	}
	for name, path := range map[string]string{"unset": "", "missing": filepath.Join(dir, "absent")} {
		t.Run(name, func(t *testing.T) {
			if uid, gid := dropIdentity(path); uid != unprivilegedID || gid != unprivilegedID {
				t.Fatalf("dropIdentity(%q) = %d, %d, want %d, %d", path, uid, gid, unprivilegedID, unprivilegedID)
			}
		})
	}
}

func TestChownTree(t *testing.T) {
	dir := t.TempDir()
	logs := filepath.Join(dir, "logs")
	nested := filepath.Join(logs, "basic-rp")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "t.log"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A symlink out of the tree is changed itself, never its target.
	if err := os.Symlink(dir, filepath.Join(logs, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := chownTree(logs, os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("chownTree: %v", err)
	}
	if err := chownTree(filepath.Join(dir, "absent"), os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("chownTree(missing) = %v, want nil", err)
	}
}
