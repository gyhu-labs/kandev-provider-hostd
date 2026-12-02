package provider

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kdlbs/kandev/pluginsdk"
)

func TestGHCLIScriptPinned(t *testing.T) {
	s := ghCLIScript(defaultGHPin())
	for _, want := range []string{
		"V=" + GHVersion,
		ghSHA256LinuxAmd64,
		"https://github.com/cli/cli/releases/download/v$V/gh_${V}_linux_amd64.tar.gz",
		"sha256sum -c",
		"ln -sf \"$D/bin/gh\" /usr/local/bin/gh",
		`fail "gh --version is not $V"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	for _, bad := range []string{"| bash", "|bash", "| sh ", "| sh\n", "apt", "%!"} {
		if strings.Contains(s, bad) {
			t.Errorf("script must not contain %q", bad)
		}
	}
	if len(ghSHA256LinuxAmd64) != 64 {
		t.Fatal("pinned gh digest must be sha256 hex")
	}
	if _, err := hex.DecodeString(ghSHA256LinuxAmd64); err != nil {
		t.Fatal("pinned gh digest must be hex")
	}
}

// fakeGHTarball writes a release-shaped tarball whose bin/gh prints the
// given version line, and returns its sha256.
func fakeGHTarball(t *testing.T, dir, version, printed string) string {
	t.Helper()
	p := filepath.Join(dir, "v"+version, "gh_"+version+"_linux_amd64.tar.gz")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	body := "#!/bin/sh\necho 'gh version " + printed + " (2026-11-25)'\necho 'https://github.com/cli/cli/releases/tag/v" + printed + "'\n"
	for _, h := range []*tar.Header{
		{Name: "gh_" + version + "_linux_amd64/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "gh_" + version + "_linux_amd64/bin/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "gh_" + version + "_linux_amd64/bin/gh", Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(body))},
	} {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func runGHScript(t *testing.T, pin ghPin) (string, error) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, tool := range []string{"curl", "sha256sum", "tar"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s", tool)
		}
	}
	cmd := exec.Command(sh, "-c", ghCLIScript(pin))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// The script really installs a verified tarball, links it, is idempotent,
// and refuses a tarball whose digest differs from the pin.
func TestGHCLIScriptInstallsVerifiedTarball(t *testing.T) {
	dist := t.TempDir()
	root := t.TempDir()
	const v = "9.8.7"
	sum := fakeGHTarball(t, dist, v, v)
	pin := ghPin{Version: v, SHA256: sum, BaseURL: "file://" + dist, Root: filepath.Join(root, "opt"), LinkDir: filepath.Join(root, "bin")}
	out, err := runGHScript(t, pin)
	if err != nil || !strings.Contains(out, "gh "+v) {
		t.Fatalf("install: %v %s", err, out)
	}
	target, err := os.Readlink(filepath.Join(pin.LinkDir, "gh"))
	if err != nil || target != filepath.Join(pin.Root, v, "bin", "gh") {
		t.Fatalf("link: %q %v", target, err)
	}
	// Second run on the same VM: no download needed (dist removed).
	if err := os.RemoveAll(dist); err != nil {
		t.Fatal(err)
	}
	if out, err := runGHScript(t, pin); err != nil {
		t.Fatalf("rerun must keep the verified install: %v %s", err, out)
	}

	// Digest mismatch: nothing installed, clear error.
	dist2, root2 := t.TempDir(), t.TempDir()
	fakeGHTarball(t, dist2, v, v)
	bad := ghPin{Version: v, SHA256: strings.Repeat("0", 64), BaseURL: "file://" + dist2, Root: filepath.Join(root2, "opt"), LinkDir: filepath.Join(root2, "bin")}
	out, err = runGHScript(t, bad)
	if err == nil || !strings.Contains(out, "gh cli: gh_"+v+"_linux_amd64.tar.gz sha256 mismatch") {
		t.Fatalf("mismatch must fail: %v %s", err, out)
	}
	if _, err := os.Lstat(filepath.Join(bad.LinkDir, "gh")); err == nil {
		t.Fatal("a mismatched tarball must not be linked")
	}

	// A binary reporting another version fails Provision.
	dist3, root3 := t.TempDir(), t.TempDir()
	sum3 := fakeGHTarball(t, dist3, v, "1.0.0")
	wrong := ghPin{Version: v, SHA256: sum3, BaseURL: "file://" + dist3, Root: filepath.Join(root3, "opt"), LinkDir: filepath.Join(root3, "bin")}
	if out, err := runGHScript(t, wrong); err == nil || !strings.Contains(out, "gh cli: gh --version is not "+v) {
		t.Fatalf("version check must fail: %v %s", err, out)
	}
}

func TestProfileGHOption(t *testing.T) {
	f := newFixture(t)
	prof, errs := ParseProfile(&pluginsdk.ExecutorProfileSnapshot{Config: f.cfg})
	if len(errs) != 0 || !prof.InstallGH {
		t.Fatalf("install_gh defaults to true: %+v %v", prof, errs)
	}
	f.cfg[cfgInstallGH] = "false"
	prof, errs = ParseProfile(&pluginsdk.ExecutorProfileSnapshot{Config: f.cfg})
	if len(errs) != 0 || prof.InstallGH {
		t.Fatalf("install_gh=false: %+v %v", prof, errs)
	}
}
