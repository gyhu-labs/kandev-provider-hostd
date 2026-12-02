package provider

import (
	"fmt"
)

// GitHub CLI on the VM. Kandev's agentctl puts a managed `gh` shim first on
// the agent's PATH (cmd/agentctl/github_cli_shim.go): it injects the Git
// credential broker's per-task token and then execs the first *real* `gh`
// it finds on PATH outside the shim directories, failing with
// "find real gh CLI: executable file not found in $PATH" when there is none.
// Kandev's own image installs gh, a bare hostd Debian image does not, so
// without this the agent can push but never open its PR.
//
// The binary is the official GitHub release tarball, pinned by version and
// sha256 (no apt repository, no installer script).
const (
	GHVersion = "2.106.0"
	// sha256 of gh_2.106.0_linux_amd64.tar.gz: equal to the release asset
	// digest GitHub reports and to gh_2.106.0_checksums.txt; the tarball's
	// build provenance passed `gh attestation verify -R cli/cli`.
	ghSHA256LinuxAmd64 = "a476449fa9625413c54a3734eded62e9e480e49f421ff08e7f3b3879c059a033"
	ghDistBase         = "https://github.com/cli/cli/releases/download"
	ghInstallRoot      = "/opt/gh"
	ghLinkDir          = "/usr/local/bin"
)

// ghPin is one pinned gh release and where it goes; tests substitute a
// local tarball and a temporary root.
type ghPin struct {
	Version, SHA256, BaseURL, Root, LinkDir string
}

func defaultGHPin() ghPin {
	return ghPin{Version: GHVersion, SHA256: ghSHA256LinuxAmd64, BaseURL: ghDistBase, Root: ghInstallRoot, LinkDir: ghLinkDir}
}

// fetchShellFunc downloads $1 to $2 with whatever the fresh image has: curl
// may be missing until apt installs it, so it falls back to wget or python3.
const fetchShellFunc = `fetch() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q -O "$2" "$1"
  elif command -v python3 >/dev/null 2>&1; then python3 -I -c 'import sys,urllib.request; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])' "$1" "$2" 2>/dev/null
  else return 1; fi
}
`

// ghCLIScript installs the pinned gh into <root>/<version>, links it as
// <linkdir>/gh and fails with a "gh cli:" message unless `gh --version`
// reports the pinned version. Idempotent: a repeated Provision on the same
// VM keeps a verified install.
func ghCLIScript(p ghPin) string {
	return fmt.Sprintf(`set -e
V=%[1]s
D=%[2]s/$V
fail() { echo "gh cli: $*" >&2; exit 1; }
%[3]sghver() { "$1" --version 2>/dev/null | head -n1 | cut -d' ' -f3; }
if [ "$(ghver "$D/bin/gh")" != "$V" ]; then
  t=$(mktemp -d)
  ok=0
  for i in $(seq 1 40); do
    if fetch "%[4]s/v$V/gh_${V}_linux_amd64.tar.gz" "$t/gh.tar.gz"; then ok=1; break; fi
    sleep 3
  done
  [ "$ok" = 1 ] || fail "download of gh_${V}_linux_amd64.tar.gz failed"
  echo "%[5]s  $t/gh.tar.gz" | sha256sum -c --quiet - >/dev/null 2>&1 || fail "gh_${V}_linux_amd64.tar.gz sha256 mismatch"
  rm -rf "$D.tmp"; mkdir -p "$D.tmp"
  tar -xzf "$t/gh.tar.gz" -C "$D.tmp" --strip-components=1 --no-same-owner || fail "unpacking gh failed"
  rm -rf "$D" "$t"; mv "$D.tmp" "$D"
fi
mkdir -p %[6]s
ln -sf "$D/bin/gh" %[6]s/gh
[ "$(ghver %[6]s/gh)" = "$V" ] || fail "gh --version is not $V"
echo "gh $V"
`, p.Version, p.Root, fetchShellFunc, p.BaseURL, p.SHA256, p.LinkDir)
}
