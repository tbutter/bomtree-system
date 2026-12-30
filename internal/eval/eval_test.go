package eval

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/repo"
)

func commitRepo(t *testing.T, files map[string]string, tag string) (dir string, sha string) {
	t.Helper()
	dir = t.TempDir()
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-b", "main")
	run("add", ".")
	run("commit", "-m", "seed")
	sha = run("rev-parse", "HEAD")
	if tag != "" {
		run("tag", "-a", tag, "-m", tag)
	}
	return dir, sha
}

func testMainRepoFiles() map[string]string {
	return map[string]string{
		"REPO.bt": `name = "bomtree"
`,
		"lib/fetch.bt": `def https_tarball(url, hash, strip_prefix = ""):
    return source_spec(handler = "https_tarball", url = url, hash = hash, strip_prefix = strip_prefix)

def git(url, rev, hash):
    return source_spec(handler = "git", url = url, rev = rev, hash = hash)
`,
		"lib/c.bt": `def c_package(name, version, src, license, aliases = None, default = False, features = None, outputs = None, build_deps = None, runtime_deps = None, configure_flags = None, build_cmd = None):
    def _cmd(ctx):
        flags = configure_flags(ctx) if type(configure_flags) == "function" else (configure_flags or [])
        return "./configure " + " ".join(flags) + "\nmake -j$(nproc)\nmake install DESTDIR=$OUT/out"
    package(
        name = name,
        version = version,
        kind = "binary",
        license = license,
        src = src,
        aliases = aliases,
        default = default,
        features = features,
        outputs = outputs or ["out", "dev"],
        build_deps = build_deps,
        runtime_deps = runtime_deps,
        build_cmd = build_cmd if build_cmd != None else _cmd,
    )
`,
		"lib/go.bt": `def go_module_versions(name, license, versions):
    mod = name.removeprefix("go-mod/")
    for ver, src in versions.items():
        package(
            name = name,
            version = ver,
            kind = "source",
            license = license,
            purl = "pkg:golang/{m}@v{v}".format(m = mod, v = ver),
            src = src,
        )

def go_binary(name, version, license, src, go, runtime_deps = None, go_deps = None, build_cmd = ""):
    package(
        name = name,
        version = version,
        kind = "binary",
        license = license,
        purl = "pkg:bomtree/{n}@{v}".format(n = name, v = version),
        src = src,
        build_deps = [go],
        runtime_deps = runtime_deps,
        source_deps = go_deps,
        build_cmd = build_cmd,
    )
`,
		"pkgs/g/glibc/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
load("//lib/c.bt", "c_package")
c_package(name = "glibc", version = "2.40", license = "LGPL-2.1-or-later", src = https_tarball("https://example.invalid/glibc-2.40.tar.xz", "sha256:0000000000000001"))
`,
		"pkgs/g/gcc/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
load("//lib/c.bt", "c_package")
c_package(name = "gcc", version = "14.2.0", license = "GPL-3.0-or-later", src = https_tarball("https://example.invalid/gcc-14.2.0.tar.xz", "sha256:0000000000000002"))
`,
		"pkgs/o/openssl/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
load("//lib/c.bt", "c_package")
c_package(name = "openssl", version = "3.3.2", aliases = {"3": "3.3.2"}, default = True, license = "Apache-2.0", src = https_tarball("https://example.invalid/openssl-3.3.2.tar.gz", "sha256:0000000000000003"), runtime_deps = ["//pkgs/g/glibc"])
`,
		"pkgs/l/libmaxminddb/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
load("//lib/c.bt", "c_package")
c_package(name = "libmaxminddb", version = "1.11.0", license = "Apache-2.0", src = https_tarball("https://example.invalid/libmaxminddb-1.11.0.tar.gz", "sha256:0000000000000004"), runtime_deps = ["//pkgs/g/glibc"])
`,
		"pkgs/n/nginx/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
load("//lib/c.bt", "c_package")

def _cfg(ctx):
    flags = ["--prefix=/usr"]
    if ctx.features.http3:
        flags.append("--with-http_v3_module")
    if ctx.features.geoip:
        flags.append("--with-http_geoip_module")
    if ctx.target.arch != ctx.host.arch:
        flags.append("--with-cc=" + ctx.target.cc)
    return flags

c_package(
    name = "nginx",
    version = "1.27.3",
    aliases = {"1.27": "1.27.3"},
    default = True,
    license = "BSD-2-Clause",
    src = https_tarball("https://example.invalid/nginx-1.27.3.tar.gz", "sha256:0000000000000005"),
    features = {
        "http3": feature(default = False, doc = "HTTP/3"),
        "geoip": feature(default = False, doc = "GeoIP"),
    },
    build_deps = ["//pkgs/g/gcc"],
    runtime_deps = lambda ctx: ["//pkgs/g/glibc", "//pkgs/o/openssl:3"] + (["//pkgs/l/libmaxminddb"] if ctx.features.geoip else []),
    outputs = ["out", "doc", "debug"],
    configure_flags = _cfg,
)
`,
		"pkgs/p/python/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
load("//lib/c.bt", "c_package")
c_package(name = "python", version = "3.12.7", aliases = {"3.12": "3.12.7"}, default = False, license = "PSF-2.0", src = https_tarball("https://example.invalid/py-3.12.7.tar.xz", "sha256:0000000000000006"))
c_package(name = "python", version = "3.13.0", aliases = {"3.13": "3.13.0"}, default = True, license = "PSF-2.0", src = https_tarball("https://example.invalid/py-3.13.0.tar.xz", "sha256:0000000000000007"))
`,
		"pkgs/g/go/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
package(name = "go", version = "1.23.2", aliases = {"1.23": "1.23.2"}, default = True, license = "BSD-3-Clause", src = https_tarball("https://example.invalid/go-1.23.2.tar.gz", "sha256:0000000000000008"))
`,
		"pkgs/c/caddy/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
load("//lib/go.bt", "go_binary")
go_binary(
    name = "caddy",
    version = "2.8.4",
    license = "Apache-2.0",
    src = https_tarball("https://example.invalid/caddy-2.8.4.tar.gz", "sha256:0000000000000009"),
    go = "//pkgs/g/go:1.23",
    runtime_deps = ["//pkgs/g/glibc"],
    go_deps = ["//sources/go-mod/golang.org/x/crypto:0.28.0"],
    build_cmd = "go build ./cmd/caddy",
)
`,
		"sources/go-mod/golang.org/x/crypto.bt": `load("//lib/fetch.bt", "git")
load("//lib/go.bt", "go_module_versions")
go_module_versions(
    name = "go-mod/golang.org/x/crypto",
    license = "BSD-3-Clause",
    versions = {
        "0.28.0": git("https://go.googlesource.com/crypto", "v0.28.0", "sha256:000000000000000a"),
        "0.31.0": git("https://go.googlesource.com/crypto", "v0.31.0", "sha256:000000000000000b"),
    },
)
`,
		// Broken package that must never be loaded unless requested (lazy evaluation check).
		"pkgs/b/broken/BUILD.bt": `this is invalid starlark syntax (((
`,
		// Cycle test packages.
		"pkgs/c/cyc-a/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
package(name = "cyc-a", version = "1.0", license = "MIT", src = https_tarball("https://example.invalid/a", "sha256:000000000000000c"), runtime_deps = ["//pkgs/c/cyc-b"])
`,
		"pkgs/c/cyc-b/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
package(name = "cyc-b", version = "1.0", license = "MIT", src = https_tarball("https://example.invalid/b", "sha256:000000000000000d"), runtime_deps = ["//pkgs/c/cyc-a"])
`,
	}
}

func TestEvaluatorFeaturesAliasesCrossAndDeterminism(t *testing.T) {
	ctx := context.Background()
	mainDir, mainSHA := commitRepo(t, testMainRepoFiles(), "v0.1.0")
	storeDir := t.TempDir()
	mgr := repo.NewManager(storeDir, map[string]string{
		"bomtree": mainDir,
	})
	host, _ := ParseArch("x86_64")
	aarch64, _ := ParseArch("aarch64")

	// 1. Caddy + source_deps + lazy evaluation (broken/BUILD.bt never touched)
	e1 := NewEvaluator(mgr, host, host, nil, nil)
	g1, err := e1.EvalRefs(ctx, []string{"bomtree@v0.1.0@" + mainSHA[:7] + "#caddy"})
	if err != nil {
		t.Fatalf("eval caddy error: %v", err)
	}
	caddy := g1.Nodes[g1.Roots[0]]
	if caddy.Package != "caddy" || caddy.Version != "2.8.4" || len(caddy.SourceDeps) != 1 {
		t.Fatalf("unexpected caddy node: %+v", caddy)
	}
	srcNode := g1.Nodes[caddy.SourceDeps[0]]
	if srcNode.Kind != "source" || srcNode.TargetArch != "any" || srcNode.PURL != "pkg:golang/golang.org/x/crypto@v0.28.0" {
		t.Fatalf("unexpected source node: %+v", srcNode)
	}

	// 2. Determinism check
	e1b := NewEvaluator(mgr, host, host, nil, nil)
	g1b, err := e1b.EvalRefs(ctx, []string{"bomtree@v0.1.0@" + mainSHA[:7] + "#caddy"})
	if err != nil {
		t.Fatalf("re-eval caddy error: %v", err)
	}
	if g1b.Nodes[g1b.Roots[0]].InputHash != caddy.InputHash {
		t.Fatalf("non-deterministic input hash: %s vs %s", g1b.Nodes[g1b.Roots[0]].InputHash, caddy.InputHash)
	}

	// 3. Multi-version alias vs default
	ep := NewEvaluator(mgr, host, host, nil, nil)
	gp, err := ep.EvalRefs(ctx, []string{"bomtree@v0.1.0#python", "bomtree@v0.1.0#python:3.12"})
	if err != nil {
		t.Fatalf("eval python error: %v", err)
	}
	if gp.Nodes[gp.Roots[0]].Version != "3.13.0" {
		t.Fatalf("default python = %s, want 3.13.0", gp.Nodes[gp.Roots[0]].Version)
	}
	if gp.Nodes[gp.Roots[1]].Version != "3.12.7" {
		t.Fatalf("python:3.12 = %s, want 3.12.7", gp.Nodes[gp.Roots[1]].Version)
	}

	// 4. Feature flags + cross-compilation (x86_64 host -> aarch64 target)
	enPlain := NewEvaluator(mgr, host, aarch64, nil, nil)
	gnPlain, err := enPlain.EvalRefs(ctx, []string{"bomtree@v0.1.0#nginx:1.27"})
	if err != nil {
		t.Fatalf("eval nginx plain error: %v", err)
	}
	nginxPlain := gnPlain.Nodes[gnPlain.Roots[0]]
	if len(nginxPlain.RuntimeDeps) != 2 {
		t.Fatalf("plain nginx runtime_deps = %v, want 2", nginxPlain.RuntimeDeps)
	}

	enFeat := NewEvaluator(mgr, host, aarch64, nil, nil)
	gnFeat, err := enFeat.EvalRefs(ctx, []string{"bomtree@v0.1.0#nginx:1.27[http3,geoip]"})
	if err != nil {
		t.Fatalf("eval nginx[http3,geoip] error: %v", err)
	}
	nginxFeat := gnFeat.Nodes[gnFeat.Roots[0]]
	if len(nginxFeat.RuntimeDeps) != 3 {
		t.Fatalf("nginx[http3,geoip] runtime_deps = %v, want 3", nginxFeat.RuntimeDeps)
	}
	for _, want := range []string{"--with-http_v3_module", "--with-http_geoip_module", "--with-cc=aarch64-linux-gnu-gcc"} {
		if !strings.Contains(nginxFeat.BuildCmd, want) {
			t.Fatalf("nginx build_cmd %q missing %q", nginxFeat.BuildCmd, want)
		}
	}
	// build_deps must stay on host arch (x86_64), runtime_deps must use target arch (aarch64).
	gccNode := gnFeat.Nodes[nginxFeat.BuildDeps[0]]
	if gccNode.TargetArch != "x86_64" {
		t.Fatalf("build_dep gcc target_arch = %q, want x86_64", gccNode.TargetArch)
	}
	for _, rid := range nginxFeat.RuntimeDeps {
		if gnFeat.Nodes[rid].TargetArch != "aarch64" {
			t.Fatalf("runtime_dep %s target_arch = %q, want aarch64", rid, gnFeat.Nodes[rid].TargetArch)
		}
	}

	// 5. Unknown feature fails loudly
	eBadFeat := NewEvaluator(mgr, host, host, nil, nil)
	if _, err := eBadFeat.EvalRefs(ctx, []string{"bomtree@v0.1.0#nginx[bogus]"}); err == nil {
		t.Fatal("expected error for unknown feature flag, got nil")
	}

	// 6. Cycle detection
	eCyc := NewEvaluator(mgr, host, host, nil, nil)
	if _, err := eCyc.EvalRefs(ctx, []string{"bomtree@v0.1.0#cyc-a"}); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle error, got: %v", err)
	}
}

func TestOverrideAcrossRepos(t *testing.T) {
	ctx := context.Background()
	mainDir, _ := commitRepo(t, testMainRepoFiles(), "v0.1.0")
	acmeFiles := map[string]string{
		"pkgs/o/openssl-fips/BUILD.bt": `package(
    name = "openssl-fips",
    version = "3.3.2-fips",
    aliases = {"3": "3.3.2-fips"},
    default = True,
    license = "Apache-2.0",
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/openssl-fips.tar.gz", hash = "sha256:00000000000000ff"),
)
`,
	}
	acmeDir, acmeSHA := commitRepo(t, acmeFiles, "v1.0.0")

	storeDir := t.TempDir()
	mgr := repo.NewManager(storeDir, map[string]string{
		"bomtree": mainDir,
		"acme":    acmeDir,
	})
	host, _ := ParseArch("x86_64")

	// Baseline without override
	eBase := NewEvaluator(mgr, host, host, nil, nil)
	gBase, err := eBase.EvalRefs(ctx, []string{"bomtree@v0.1.0#nginx:1.27"})
	if err != nil {
		t.Fatalf("baseline eval error: %v", err)
	}
	baseHash := gBase.Nodes[gBase.Roots[0]].InputHash

	// With override swapping bomtree#openssl:3 -> acme#openssl-fips:3
	ov := []OverrideRule{
		{
			Target:      "bomtree#openssl:3",
			Replacement: "acme@v1.0.0@" + acmeSHA[:7] + "#openssl-fips:3",
		},
	}
	eOv := NewEvaluator(mgr, host, host, ov, nil)
	gOv, err := eOv.EvalRefs(ctx, []string{"bomtree@v0.1.0#nginx:1.27"})
	if err != nil {
		t.Fatalf("override eval error: %v", err)
	}
	ovNginx := gOv.Nodes[gOv.Roots[0]]
	if ovNginx.InputHash == baseHash {
		t.Fatal("expected override to change nginx input_hash")
	}

	foundFIPS := false
	for _, rid := range ovNginx.RuntimeDeps {
		dep := gOv.Nodes[rid]
		if dep.Package == "openssl-fips" {
			foundFIPS = true
			if dep.OverriddenFrom == "" {
				t.Fatal("expected OverriddenFrom to be recorded on openssl-fips node")
			}
		}
	}
	if !foundFIPS {
		t.Fatalf("expected openssl-fips in nginx runtime_deps, got %v", ovNginx.RuntimeDeps)
	}

	// Override loop detection
	loopOv := []OverrideRule{
		{Target: "bomtree#openssl:3", Replacement: "acme@v1.0.0#openssl-fips:3"},
		{Target: "acme#openssl-fips:3", Replacement: "bomtree@v0.1.0#openssl:3"},
	}
	eLoop := NewEvaluator(mgr, host, host, loopOv, nil)
	if _, err := eLoop.EvalRefs(ctx, []string{"bomtree@v0.1.0#nginx:1.27"}); err == nil || !strings.Contains(err.Error(), "override loop") {
		t.Fatalf("expected override loop error, got: %v", err)
	}
}

func TestEvalSelfPackageOverride(t *testing.T) {
	ctx := context.Background()
	files := map[string]string{
		"REPO.bt": `repo_meta(name = "bomtree", schema_version = 1, platforms = ["x86_64"])`,
		"pkgs/m/mesa/BUILD.bt": `
package(
    name = "mesa",
    version = "2.0",
    default = True,
    kind = "binary",
    src = source_spec(handler = "https_tarball", url = "https://example.com/mesa-2.0.tar.gz", hash = "sha256:0000000000000001"),
    features = {"llvm": feature(default = True)},
    license = "MIT",
)
package(
    name = "mesa",
    version = "1.0",
    kind = "binary",
    src = source_spec(handler = "https_tarball", url = "https://example.com/mesa-1.0.tar.gz", hash = "sha256:0000000000000002"),
    features = {"llvm": feature(default = True)},
    license = "MIT",
)
`,
		"pkgs/a/app/BUILD.bt": `
package(
    name = "app",
    version = "1.0",
    kind = "binary",
    src = source_spec(handler = "https_tarball", url = "https://example.com/app-1.0.tar.gz", hash = "sha256:0000000000000003"),
    runtime_deps = ["//pkgs/m/mesa"],
    license = "MIT",
)
`,
	}
	repoDir, _ := commitRepo(t, files, "v0.1.0")
	mgr := repo.NewManager(t.TempDir(), map[string]string{"bomtree": repoDir})
	host, _ := ParseArch("x86_64")

	// 1. Same-package feature override works transitively and when replacement ref is requested directly.
	newEval := func(ov []OverrideRule) *Evaluator {
		e := NewEvaluator(mgr, host, host, ov, nil)
		e.DefaultRevs = map[string]string{"bomtree": "v0.1.0"}
		return e
	}
	featOv := []OverrideRule{
		{Target: "bomtree#mesa", Replacement: "bomtree#mesa[-llvm]"},
	}
	eFeat := newEval(featOv)
	gFeat, err := eFeat.EvalRefs(ctx, []string{"bomtree@v0.1.0#app:1.0"})
	if err != nil {
		t.Fatalf("self-package feature override failed: %v", err)
	}
	appNode := gFeat.Nodes[gFeat.Roots[0]]
	if len(appNode.RuntimeDeps) != 1 {
		t.Fatalf("expected 1 runtime_dep on app, got %v", appNode.RuntimeDeps)
	}
	mesaNode := gFeat.Nodes[appNode.RuntimeDeps[0]]
	if mesaNode.Features["llvm"] {
		t.Fatalf("expected mesa feature llvm=false, got %v", mesaNode.Features)
	}
	if mesaNode.OverriddenFrom == "" {
		t.Fatal("expected OverriddenFrom to be recorded on overridden mesa node")
	}

	eFeatDirect := newEval(featOv)
	gDirect, err := eFeatDirect.EvalRefs(ctx, []string{"bomtree@v0.1.0#mesa[-llvm]"})
	if err != nil {
		t.Fatalf("direct eval of overridden mesa[-llvm] failed: %v", err)
	}
	directMesa := gDirect.Nodes[gDirect.Roots[0]]
	if directMesa.Features["llvm"] {
		t.Fatalf("expected direct mesa[-llvm] to have llvm=false, got %v", directMesa.Features)
	}
	if directMesa.OverriddenFrom != "" {
		t.Fatalf("expected unchanged direct mesa[-llvm] to leave OverriddenFrom empty, got %q", directMesa.OverriddenFrom)
	}

	// 2. Same-package version pin override works.
	verOv := []OverrideRule{
		{Target: "bomtree#mesa", Replacement: "bomtree#mesa:1.0"},
	}
	eVer := newEval(verOv)
	gVer, err := eVer.EvalRefs(ctx, []string{"bomtree@v0.1.0#app:1.0"})
	if err != nil {
		t.Fatalf("self-package version pin override failed: %v", err)
	}
	verMesa := gVer.Nodes[gVer.Nodes[gVer.Roots[0]].RuntimeDeps[0]]
	if verMesa.Version != "1.0" {
		t.Fatalf("expected pinned mesa version 1.0, got %s", verMesa.Version)
	}

	// 3. Identity self-loop still fails.
	idOv := []OverrideRule{
		{Target: "bomtree#mesa", Replacement: "bomtree#mesa"},
	}
	eID := newEval(idOv)
	if _, err := eID.EvalRefs(ctx, []string{"bomtree@v0.1.0#app:1.0"}); err == nil || !strings.Contains(err.Error(), "override loop") {
		t.Fatalf("expected override loop error for identity self-override, got: %v", err)
	}
}

func TestEvalWorkspaceSource(t *testing.T) {
	src := []byte(`
repos = {
    "bomtree": repo(url = "https://github.com/bomtree/bomtree", rev = "v2026.12@9f86d08"),
    "acme":    repo(url = "https://git.acme.internal/bomtree-pkgs", rev = "e4f5a6b"),
}

overrides = [
    override(target = "bomtree#openssl:3", replacement = "acme#openssl-fips:3"),
]

shell(
    name = "dev",
    packages = ["bomtree#go:1.23", "bomtree#nginx:1.27[http3,geoip]"],
    env = {"CGO_ENABLED": "0"},
)
`)
	cfg, err := EvalWorkspaceSource("bomtree.bt", src)
	if err != nil {
		t.Fatalf("EvalWorkspaceSource error: %v", err)
	}
	bt := cfg.Repos["bomtree"]
	if bt.Rev != "v2026.12" || bt.CommitPrefix != "9f86d08" {
		t.Fatalf("unexpected bomtree repo decl: %+v", bt)
	}
	if len(cfg.Overrides) != 1 || cfg.Overrides[0].Target != "bomtree#openssl:3" {
		t.Fatalf("unexpected overrides: %+v", cfg.Overrides)
	}
	dev, ok := cfg.Shells["dev"]
	if !ok || len(dev.Packages) != 2 || dev.Env["CGO_ENABLED"] != "0" {
		t.Fatalf("unexpected dev shell: %+v", dev)
	}
}

func TestEvalWorkspaceImageDecl(t *testing.T) {
	src := []byte(`
repos = {
    "bomtree": repo(url = "https://github.com/bomtree/bomtree", rev = "v2026.12@9f86d08"),
}

image(
    name = "web",
    packages = ["bomtree#nginx", "bomtree#ca-certificates"],
    outputs = ["out"],
    targets = ["amd64", "aarch64"],
    tag = "my-web:latest",
    entrypoint = ["/usr/sbin/nginx", "-g", "daemon off;"],
    cmd = [],
    env = {"APP_ENV": "prod"},
    workdir = "/srv",
    user = "nonroot",
    exposed_ports = ["80/tcp", "443/tcp"],
    labels = {"org.example.service": "web"},
    overlay = "./overlay",
)

image(
    name = "api",
    packages = ["bomtree#caddy"],
)
`)
	cfg, err := EvalWorkspaceSource("bomtree.bt", src)
	if err != nil {
		t.Fatalf("EvalWorkspaceSource error: %v", err)
	}
	names := cfg.SortedImageNames()
	if len(names) != 2 || names[0] != "api" || names[1] != "web" {
		t.Fatalf("SortedImageNames() = %v, want [api web]", names)
	}
	web := cfg.Images["web"]
	if web.Tag != "my-web:latest" || web.WorkingDir != "/srv" || web.User != "nonroot" || web.Overlay != "./overlay" {
		t.Fatalf("unexpected web image: %+v", web)
	}
	if len(web.Targets) != 2 || web.Targets[0] != "x86_64" || web.Targets[1] != "aarch64" {
		t.Fatalf("expected normalized targets [x86_64 aarch64], got %v", web.Targets)
	}
	if len(web.Entrypoint) != 3 || web.Env["APP_ENV"] != "prod" || web.Labels["org.example.service"] != "web" {
		t.Fatalf("unexpected web entrypoint/env/labels: %+v", web)
	}

	// Duplicate image name rejected.
	dupSrc := []byte(`
image(name = "dup", packages = ["a"])
image(name = "dup", packages = ["b"])
`)
	if _, err := EvalWorkspaceSource("dup.bt", dupSrc); err == nil || !strings.Contains(err.Error(), "duplicate image") {
		t.Fatalf("expected duplicate image error, got %v", err)
	}

	// Invalid target arch rejected.
	badTargetSrc := []byte(`
image(name = "bad", packages = ["a"], targets = ["riscv99"])
`)
	if _, err := EvalWorkspaceSource("bad.bt", badTargetSrc); err == nil || !strings.Contains(err.Error(), "unsupported architecture") {
		t.Fatalf("expected unsupported architecture error, got %v", err)
	}
}

func TestImplicitDefaultRevs(t *testing.T) {
	ctx := context.Background()
	host, _ := ParseArch("x86_64")
	mainDir, sha1 := commitRepo(t, testMainRepoFiles(), "v0.1.0")
	// Add a second commit tagged v0.2.0.
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", mainDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	if err := os.WriteFile(filepath.Join(mainDir, "MARKER"), []byte("v0.2.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "MARKER")
	run("commit", "-m", "v0.2.0")
	sha2 := run("rev-parse", "HEAD")
	run("tag", "-a", "v0.2.0", "-m", "v0.2.0")

	acmeDir, _ := commitRepo(t, map[string]string{"REPO.bt": "name = \"acme\"\n"}, "v1.0.0")

	mgr := repo.NewManager(t.TempDir(), map[string]string{
		"bomtree": mainDir,
		"acme":    acmeDir,
	})
	ev := NewEvaluator(mgr, host, host, nil, nil)
	ev.DefaultRevs = map[string]string{"bomtree": "v0.2.0"}

	// Implicit resolution uses DefaultRevs and caches into RepoPins.
	g, err := ev.EvalRefs(ctx, []string{"bomtree#nginx"})
	if err != nil {
		t.Fatalf("EvalRefs(bomtree#nginx) failed: %v", err)
	}
	if len(g.Roots) != 1 {
		t.Fatalf("expected 1 root, got %d", len(g.Roots))
	}
	pinned, ok := ev.RepoPins["bomtree"]
	if !ok || pinned.CommitSHA != sha2 || pinned.Rev != "v0.2.0" || pinned.Alias != "bomtree" {
		t.Fatalf("expected bomtree cached at v0.2.0 (%s), got %+v (ok=%v)", sha2, pinned, ok)
	}

	// Explicit @rev bypasses DefaultRevs.
	gOld, err := ev.EvalRefs(ctx, []string{"bomtree@v0.1.0#nginx"})
	if err != nil {
		t.Fatalf("EvalRefs(bomtree@v0.1.0#nginx) failed: %v", err)
	}
	foundOld := false
	for _, rr := range gOld.Repos {
		if rr.CommitSHA == sha1 && rr.Rev == "v0.1.0" {
			foundOld = true
		}
	}
	if !foundOld {
		t.Fatalf("expected explicit v0.1.0 commit %s in graph repos: %+v", sha1, gOld.Repos)
	}

	// Other repos without DefaultRevs or pins still fail loudly.
	if _, err := ev.EvalRefs(ctx, []string{"acme#openssl-fips"}); err == nil || !strings.Contains(err.Error(), "has no revision and no pin") {
		t.Fatalf("expected missing revision/pin error for acme, got: %v", err)
	}
}

func TestPackageHomepage(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()
	files := map[string]string{
		"REPO.bt": "name = \"test\"\nschema_version = 1\nsupported_platforms = [\"x86_64\", \"aarch64\"]\n",
		"pkgs/h/hello/BUILD.bt": `package(
    name = "hello",
    version = "1.0.0",
    license = "MIT",
    homepage = "https://example.org/hello",
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/hello.tar.gz", hash = "sha256:0000000000000001"),
    build_cmd = "echo hi",
)
`,
		"pkgs/b/bad-ftp/BUILD.bt": `package(
    name = "bad-ftp",
    version = "1.0.0",
    license = "MIT",
    homepage = "ftp://example.org",
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/a.tar.gz", hash = "sha256:0000000000000001"),
)
`,
		"pkgs/b/bad-url/BUILD.bt": `package(
    name = "bad-url",
    version = "1.0.0",
    license = "MIT",
    homepage = "not-a-url",
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/a.tar.gz", hash = "sha256:0000000000000001"),
)
`,
		"pkgs/b/bad-host/BUILD.bt": `package(
    name = "bad-host",
    version = "1.0.0",
    license = "MIT",
    homepage = "https://",
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/a.tar.gz", hash = "sha256:0000000000000001"),
)
`,
	}
	for rel, content := range files {
		p := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@bomtree.local",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@bomtree.local",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-b", "main")
	run("add", ".")
	run("commit", "-m", "v1")
	sha1 := run("rev-parse", "HEAD")

	// Commit 2 removes homepage (identical build inputs) and verifies InputHash is unchanged.
	noHome := strings.Replace(files["pkgs/h/hello/BUILD.bt"], "    homepage = \"https://example.org/hello\",\n", "", 1)
	if err := os.WriteFile(filepath.Join(repoDir, "pkgs/h/hello/BUILD.bt"), []byte(noHome), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "v2")
	sha2 := run("rev-parse", "HEAD")

	// Commit 3 changes homepage to a different valid URL.
	diffHome := strings.Replace(files["pkgs/h/hello/BUILD.bt"], "https://example.org/hello", "http://example.com/hello-alt", 1)
	if err := os.WriteFile(filepath.Join(repoDir, "pkgs/h/hello/BUILD.bt"), []byte(diffHome), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "v3")
	sha3 := run("rev-parse", "HEAD")

	mgr := repo.NewManager(t.TempDir(), map[string]string{"bomtree": "file://" + filepath.ToSlash(repoDir)})
	host, _ := ParseArch("x86_64")

	evalOne := func(refStr string) (*Node, error) {
		ev := NewEvaluator(mgr, host, host, nil, nil)
		g, err := ev.EvalRefs(ctx, []string{refStr})
		if err != nil {
			return nil, err
		}
		return g.Nodes[g.Roots[0]], nil
	}

	n1, err := evalOne("bomtree@" + sha1 + "#hello")
	if err != nil {
		t.Fatalf("eval v1: %v", err)
	}
	if n1.Homepage != "https://example.org/hello" {
		t.Fatalf("expected homepage https://example.org/hello, got %q", n1.Homepage)
	}
	n2, err := evalOne("bomtree@" + sha2 + "#hello")
	if err != nil {
		t.Fatalf("eval v2: %v", err)
	}
	if n2.Homepage != "" {
		t.Fatalf("expected empty homepage on v2, got %q", n2.Homepage)
	}
	n3, err := evalOne("bomtree@" + sha3 + "#hello")
	if err != nil {
		t.Fatalf("eval v3: %v", err)
	}
	if n3.Homepage != "http://example.com/hello-alt" {
		t.Fatalf("expected homepage http://example.com/hello-alt, got %q", n3.Homepage)
	}
	if n1.InputHash != n2.InputHash || n1.InputHash != n3.InputHash {
		t.Fatalf("homepage must not affect InputHash: v1=%s v2=%s v3=%s", n1.InputHash, n2.InputHash, n3.InputHash)
	}

	for _, bad := range []string{"bad-ftp", "bad-url", "bad-host"} {
		if _, err := evalOne("bomtree@" + sha1 + "#" + bad); err == nil || !strings.Contains(err.Error(), "invalid homepage") {
			t.Fatalf("expected invalid homepage error for %s, got: %v", bad, err)
		}
	}
}

func TestPackageTestCmd(t *testing.T) {
	ctx := context.Background()
	files := map[string]string{
		"REPO.bt": `name = "bomtree"
`,
		"pkgs/t/tool/BUILD.bt": `
package(
    name = "tool",
    version = "1.2.3",
    kind = "binary",
    license = "MIT",
    src = source_spec(
        handler = "https_tarball",
        url = "https://example.com/tool-1.2.3.tar.gz",
        hash = "sha256:0123456789abcdef0123456789abcdef",
    ),
    build_cmd = "true",
)
`,
		"pkgs/s/strtool/BUILD.bt": `
package(
    name = "strtool",
    version = "1.2.3",
    kind = "binary",
    license = "MIT",
    src = source_spec(
        handler = "https_tarball",
        url = "https://example.com/tool-1.2.3.tar.gz",
        hash = "sha256:0123456789abcdef0123456789abcdef",
    ),
    build_cmd = "true",
    test_cmd = 'strtool --version | grep -qx "strtool 1.2.3"',
)
`,
		"pkgs/l/lamtool/BUILD.bt": `
package(
    name = "lamtool",
    version = "2.0.0",
    kind = "binary",
    license = "MIT",
    src = source_spec(
        handler = "https_tarball",
        url = "https://example.com/tool-2.0.0.tar.gz",
        hash = "sha256:0123456789abcdef0123456789abcdef",
    ),
    build_cmd = "true",
    test_cmd = lambda ctx: "{n} --version | grep -qx \"{n} {v} {arch}\"".format(
        n = ctx.name,
        v = ctx.version,
        arch = ctx.target.arch,
    ),
)
`,
	}
	repoDir, sha1 := commitRepo(t, files, "")

	// Commit 2 adds test_cmd to `tool` — must change InputHash relative to sha1.
	updated := strings.Replace(files["pkgs/t/tool/BUILD.bt"],
		`build_cmd = "true",`,
		"build_cmd = \"true\",\n    test_cmd = \"tool --version\",",
		1)
	if err := os.WriteFile(filepath.Join(repoDir, "pkgs/t/tool/BUILD.bt"), []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	run("add", ".")
	run("commit", "-m", "add test_cmd")
	sha2 := run("rev-parse", "HEAD")

	mgr := repo.NewManager(t.TempDir(), map[string]string{"bomtree": "file://" + filepath.ToSlash(repoDir)})
	host, _ := ParseArch("x86_64")

	evalOne := func(refStr string) *Node {
		t.Helper()
		ev := NewEvaluator(mgr, host, host, nil, nil)
		g, err := ev.EvalRefs(ctx, []string{refStr})
		if err != nil {
			t.Fatalf("eval %s: %v", refStr, err)
		}
		return g.Nodes[g.Roots[0]]
	}

	nBase := evalOne("bomtree@" + sha1 + "#tool")
	if nBase.TestCmd != "" {
		t.Fatalf("expected empty TestCmd, got %q", nBase.TestCmd)
	}
	// Verify omitempty preserves hash identical to Node with no test_cmd field.
	nBaseCopy := *nBase
	nBaseCopy.InputHash = ""
	if err := nBaseCopy.ComputeInputHash(nil); err != nil {
		t.Fatal(err)
	}
	if nBaseCopy.InputHash != nBase.InputHash {
		t.Fatalf("InputHash mismatch: got %s want %s", nBaseCopy.InputHash, nBase.InputHash)
	}

	nWithTest := evalOne("bomtree@" + sha2 + "#tool")
	if nWithTest.TestCmd != "tool --version" {
		t.Fatalf("expected TestCmd 'tool --version', got %q", nWithTest.TestCmd)
	}
	if nWithTest.InputHash == nBase.InputHash {
		t.Fatalf("adding test_cmd must change InputHash (%s)", nBase.InputHash)
	}

	nStr := evalOne("bomtree@" + sha1 + "#strtool")
	if nStr.TestCmd != `strtool --version | grep -qx "strtool 1.2.3"` {
		t.Fatalf("unexpected strtool TestCmd: %q", nStr.TestCmd)
	}

	nLam := evalOne("bomtree@" + sha1 + "#lamtool")
	if nLam.TestCmd != `lamtool --version | grep -qx "lamtool 2.0.0 x86_64"` {
		t.Fatalf("unexpected lamtool TestCmd: %q", nLam.TestCmd)
	}
}

func TestPackageExtraSrcs(t *testing.T) {
	ctx := context.Background()
	repoDir := t.TempDir()
	files := map[string]string{
		"REPO.bt": "name = \"test\"\nschema_version = 1\nsupported_platforms = [\"x86_64\", \"aarch64\"]\n",
		"pkgs/t/tool/BUILD.bt": `package(
    name = "tool",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/tool.tar.gz", hash = "sha256:0000000000000001"),
    build_cmd = "echo ok",
)
`,
		"pkgs/e/empty/BUILD.bt": `package(
    name = "empty",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/tool.tar.gz", hash = "sha256:0000000000000001"),
    extra_srcs = {},
    build_cmd = "echo ok",
)
`,
		"pkgs/s/static/BUILD.bt": `package(
    name = "static",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/tool.tar.gz", hash = "sha256:0000000000000001"),
    extra_srcs = {
        "helper": source_spec(handler = "https_tarball", url = "https://example.invalid/helper.tar.gz", hash = "sha256:0000000000000002"),
    },
    build_cmd = "echo ok",
)
`,
		"pkgs/l/lam/BUILD.bt": `package(
    name = "lam",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/tool.tar.gz", hash = "sha256:0000000000000001"),
    extra_srcs = lambda ctx: {
        "bootstrap": source_spec(
            handler = "https_tarball",
            url = "https://example.invalid/boot-" + ctx.host.os + "-" + ctx.host.arch + ".tar.gz",
            hash = "sha256:0000000000000003" if ctx.host.arch == "x86_64" else "sha256:0000000000000004",
        ),
    },
    build_cmd = "echo ok",
)
`,
		"pkgs/b/bad-dotdot/BUILD.bt": `package(
    name = "bad-dotdot",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/a.tar.gz", hash = "sha256:0000000000000001"),
    extra_srcs = {"../bad": source_spec(handler = "https_tarball", url = "https://example.invalid/b.tar.gz", hash = "sha256:0000000000000002")},
)
`,
		"pkgs/b/bad-slash/BUILD.bt": `package(
    name = "bad-slash",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/a.tar.gz", hash = "sha256:0000000000000001"),
    extra_srcs = {"a/b": source_spec(handler = "https_tarball", url = "https://example.invalid/b.tar.gz", hash = "sha256:0000000000000002")},
)
`,
		"pkgs/b/bad-empty/BUILD.bt": `package(
    name = "bad-empty",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/a.tar.gz", hash = "sha256:0000000000000001"),
    extra_srcs = {"": source_spec(handler = "https_tarball", url = "https://example.invalid/b.tar.gz", hash = "sha256:0000000000000002")},
)
`,
	}
	for rel, content := range files {
		p := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@bomtree.local",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@bomtree.local",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-b", "main")
	run("add", ".")
	run("commit", "-m", "v1")
	sha1 := run("rev-parse", "HEAD")

	// Commit 2 changes static extra_srcs hash and verifies InputHash changes.
	changedStatic := strings.Replace(files["pkgs/s/static/BUILD.bt"], "0000000000000002", "00000000000000ff", 1)
	if err := os.WriteFile(filepath.Join(repoDir, "pkgs/s/static/BUILD.bt"), []byte(changedStatic), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "v2")
	sha2 := run("rev-parse", "HEAD")

	mgr := repo.NewManager(t.TempDir(), map[string]string{"bomtree": "file://" + filepath.ToSlash(repoDir)})
	x86, _ := ParseArch("x86_64")
	arm, _ := ParseArch("aarch64")

	evalWithHost := func(refStr string, host Platform) (*Node, error) {
		ev := NewEvaluator(mgr, host, host, nil, nil)
		g, err := ev.EvalRefs(ctx, []string{refStr})
		if err != nil {
			return nil, err
		}
		return g.Nodes[g.Roots[0]], nil
	}

	nBase, err := evalWithHost("bomtree@"+sha1+"#tool", x86)
	if err != nil {
		t.Fatalf("eval tool: %v", err)
	}
	if len(nBase.ExtraSources) != 0 {
		t.Fatalf("expected no ExtraSources, got %v", nBase.ExtraSources)
	}
	nEmpty, err := evalWithHost("bomtree@"+sha1+"#empty", x86)
	if err != nil {
		t.Fatalf("eval empty: %v", err)
	}
	if nEmpty.ExtraSources != nil {
		t.Fatalf("expected nil ExtraSources for {}, got %v", nEmpty.ExtraSources)
	}

	nStatic1, err := evalWithHost("bomtree@"+sha1+"#static", x86)
	if err != nil {
		t.Fatalf("eval static v1: %v", err)
	}
	if nStatic1.ExtraSources["helper"].Hash != "sha256:0000000000000002" {
		t.Fatalf("unexpected static extra_src: %+v", nStatic1.ExtraSources)
	}
	nStatic2, err := evalWithHost("bomtree@"+sha2+"#static", x86)
	if err != nil {
		t.Fatalf("eval static v2: %v", err)
	}
	if nStatic1.InputHash == nStatic2.InputHash {
		t.Fatalf("changing extra_srcs must change InputHash (%s)", nStatic1.InputHash)
	}

	// Verify omitempty: stripping ExtraSources from a Node matches baseline hash.
	nCopy := *nStatic1
	nCopy.ExtraSources = nil
	nCopy.InputHash = ""
	if err := nCopy.ComputeInputHash(nil); err != nil {
		t.Fatal(err)
	}
	nBaseCopy := *nBase
	nBaseCopy.Package = "static"
	nBaseCopy.InputHash = ""
	if err := nBaseCopy.ComputeInputHash(nil); err != nil {
		t.Fatal(err)
	}
	if nCopy.InputHash != nBaseCopy.InputHash {
		t.Fatalf("omitempty InputHash mismatch: got %s want %s", nCopy.InputHash, nBaseCopy.InputHash)
	}

	// Lambda ctx.host selection.
	nLamX86, err := evalWithHost("bomtree@"+sha1+"#lam", x86)
	if err != nil {
		t.Fatalf("eval lam x86_64: %v", err)
	}
	if nLamX86.ExtraSources["bootstrap"].URL != "https://example.invalid/boot-linux-x86_64.tar.gz" {
		t.Fatalf("unexpected x86_64 lam extra_src: %+v", nLamX86.ExtraSources)
	}
	nLamArm, err := evalWithHost("bomtree@"+sha1+"#lam", arm)
	if err != nil {
		t.Fatalf("eval lam aarch64: %v", err)
	}
	if nLamArm.ExtraSources["bootstrap"].URL != "https://example.invalid/boot-linux-aarch64.tar.gz" {
		t.Fatalf("unexpected aarch64 lam extra_src: %+v", nLamArm.ExtraSources)
	}

	for _, bad := range []string{"bad-dotdot", "bad-slash", "bad-empty"} {
		if _, err := evalWithHost("bomtree@"+sha1+"#"+bad, x86); err == nil || !strings.Contains(err.Error(), "invalid key") {
			t.Fatalf("expected invalid key error for %s, got: %v", bad, err)
		}
	}
}

func TestPackageMaintainer(t *testing.T) {
	ctx := context.Background()
	files := map[string]string{
		"REPO.bt": `name = "bomtree"` + "\n",
		"lib/fetch.bt": `def https_tarball(url, hash, strip_prefix = ""):
    return source_spec(handler = "https_tarball", url = url, hash = hash, strip_prefix = strip_prefix)
`,
		"pkgs/a/alpha/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
package(
    name = "alpha",
    version = "1.0.0",
    license = "MIT",
    maintainer = "Alice <alice@example.com>",
    src = https_tarball(
        url = "https://example.invalid/alpha-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    ),
    build_cmd = "true",
)
`,
		"pkgs/b/beta/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
package(
    name = "beta",
    version = "1.0.0",
    license = "MIT",
    src = https_tarball(
        url = "https://example.invalid/beta-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000002",
    ),
    build_cmd = "true",
)
`,
	}
	repoDir, sha := commitRepo(t, files, "")
	mgr := repo.NewManager(t.TempDir(), map[string]string{"bomtree": "file://" + filepath.ToSlash(repoDir)})
	host, _ := ParseArch("x86_64")
	ev := NewEvaluator(mgr, host, host, nil, nil)

	g, err := ev.EvalRefs(ctx, []string{"bomtree@" + sha + "#alpha", "bomtree@" + sha + "#beta"})
	if err != nil {
		t.Fatalf("EvalRefs failed: %v", err)
	}
	alpha := g.Nodes[g.Roots[0]]
	beta := g.Nodes[g.Roots[1]]
	if alpha.Maintainer != "Alice <alice@example.com>" {
		t.Fatalf("alpha.Maintainer = %q, want %q", alpha.Maintainer, "Alice <alice@example.com>")
	}
	if beta.Maintainer != "" {
		t.Fatalf("beta.Maintainer = %q, want empty", beta.Maintainer)
	}

	// Maintainer is metadata only and must not affect InputHash.
	alphaNoMaint := *alpha
	alphaNoMaint.Maintainer = ""
	alphaNoMaint.InputHash = ""
	if err := alphaNoMaint.ComputeInputHash(nil); err != nil {
		t.Fatal(err)
	}
	if alphaNoMaint.InputHash != alpha.InputHash {
		t.Fatalf("maintainer must not change InputHash: got %s, want %s", alphaNoMaint.InputHash, alpha.InputHash)
	}
}

func TestPackageDescription(t *testing.T) {
	ctx := context.Background()
	files := map[string]string{
		"REPO.bt": `name = "bomtree"` + "\n",
		"lib/fetch.bt": `def https_tarball(url, hash, strip_prefix = ""):
    return source_spec(handler = "https_tarball", url = url, hash = hash, strip_prefix = strip_prefix)
`,
		"pkgs/a/alpha/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
package(
    name = "alpha",
    version = "1.0.0",
    license = "MIT",
    description = "  Tiny test utility  ",
    src = https_tarball(
        url = "https://example.invalid/alpha-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    ),
    build_cmd = "true",
)
`,
		"pkgs/b/beta/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
package(
    name = "beta",
    version = "1.0.0",
    license = "MIT",
    src = https_tarball(
        url = "https://example.invalid/beta-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000002",
    ),
    build_cmd = "true",
)
`,
		"pkgs/m/multi/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
package(
    name = "multi",
    version = "1.0.0",
    license = "MIT",
    description = "line one\nline two",
    src = https_tarball(
        url = "https://example.invalid/multi-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000003",
    ),
    build_cmd = "true",
)
`,
		"pkgs/c/crlf/BUILD.bt": `load("//lib/fetch.bt", "https_tarball")
package(
    name = "crlf",
    version = "1.0.0",
    license = "MIT",
    description = "line one\rline two",
    src = https_tarball(
        url = "https://example.invalid/crlf-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000004",
    ),
    build_cmd = "true",
)
`,
	}
	repoDir, sha := commitRepo(t, files, "")
	mgr := repo.NewManager(t.TempDir(), map[string]string{"bomtree": "file://" + filepath.ToSlash(repoDir)})
	host, _ := ParseArch("x86_64")
	ev := NewEvaluator(mgr, host, host, nil, nil)

	g, err := ev.EvalRefs(ctx, []string{"bomtree@" + sha + "#alpha", "bomtree@" + sha + "#beta"})
	if err != nil {
		t.Fatalf("EvalRefs failed: %v", err)
	}
	alpha := g.Nodes[g.Roots[0]]
	beta := g.Nodes[g.Roots[1]]
	if alpha.Description != "Tiny test utility" {
		t.Fatalf("alpha.Description = %q, want %q", alpha.Description, "Tiny test utility")
	}
	if beta.Description != "" {
		t.Fatalf("beta.Description = %q, want empty", beta.Description)
	}

	// Description is metadata only and must not affect InputHash.
	alphaNoDesc := *alpha
	alphaNoDesc.Description = ""
	alphaNoDesc.InputHash = ""
	if err := alphaNoDesc.ComputeInputHash(nil); err != nil {
		t.Fatal(err)
	}
	if alphaNoDesc.InputHash != alpha.InputHash {
		t.Fatalf("description must not change InputHash: got %s, want %s", alphaNoDesc.InputHash, alpha.InputHash)
	}

	for _, bad := range []string{"multi", "crlf"} {
		if _, err := ev.EvalRefs(ctx, []string{"bomtree@" + sha + "#" + bad}); err == nil || !strings.Contains(err.Error(), "invalid description") {
			t.Fatalf("expected invalid description error for %s, got: %v", bad, err)
		}
	}
}

func TestPackagePatches(t *testing.T) {
	ctx := context.Background()
	patchA := "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-old\n+newA\n"
	patchB := "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-newA\n+newB\n"
	patchLinux := "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-old\n+linux\n"

	files := map[string]string{
		"REPO.bt": `name = "bomtree"
`,
		"pkgs/p/plain/BUILD.bt": `
package(
    name = "plain",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(
        handler = "https_tarball",
        url = "https://example.invalid/plain-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    ),
    build_cmd = "true",
)
`,
		"pkgs/p/patched/a.patch": patchA,
		"pkgs/p/patched/b.patch": patchB,
		"pkgs/p/patched/BUILD.bt": `
package(
    name = "patched",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(
        handler = "https_tarball",
        url = "https://example.invalid/patched-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    ),
    patches = [
        "a.patch",
        patch("b.patch", fixes = ["cve-2026-1234", "CVE-2026-1235"]),
    ],
    build_cmd = "true",
)
`,
		"pkgs/d/dyn/linux.patch": patchLinux,
		"pkgs/d/dyn/BUILD.bt": `
package(
    name = "dyn",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(
        handler = "https_tarball",
        url = "https://example.invalid/dyn-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    ),
    features = {"extra": feature(default = False)},
    patches = lambda ctx: ["linux.patch"] if ctx.target.os == "linux" and ctx.features.extra else [],
    build_cmd = "true",
)
`,
		"pkgs/m/missing/BUILD.bt": `
package(
    name = "missing",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(
        handler = "https_tarball",
        url = "https://example.invalid/missing-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    ),
    patches = ["nope.patch"],
    build_cmd = "true",
)
`,
		"pkgs/b/bad-trav/BUILD.bt": `
package(
    name = "bad-trav",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(
        handler = "https_tarball",
        url = "https://example.invalid/bad-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    ),
    patches = ["../escape.patch"],
    build_cmd = "true",
)
`,
		"pkgs/b/bad-abs/BUILD.bt": `
package(
    name = "bad-abs",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(
        handler = "https_tarball",
        url = "https://example.invalid/bad-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    ),
    patches = ["/abs.patch"],
    build_cmd = "true",
)
`,
		"pkgs/b/bad-ext/BUILD.bt": `
package(
    name = "bad-ext",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(
        handler = "https_tarball",
        url = "https://example.invalid/bad-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    ),
    patches = ["not-a-patch.txt"],
    build_cmd = "true",
)
`,
		"pkgs/b/bad-dup/BUILD.bt": `
package(
    name = "bad-dup",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(
        handler = "https_tarball",
        url = "https://example.invalid/bad-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    ),
    patches = ["a.patch", patch("a.patch", fixes = ["CVE-2026-1234"])],
    build_cmd = "true",
)
`,
		"pkgs/b/bad-cve/BUILD.bt": `
package(
    name = "bad-cve",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(
        handler = "https_tarball",
        url = "https://example.invalid/bad-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    ),
    patches = [patch("a.patch", fixes = ["not-a-cve"])],
    build_cmd = "true",
)
`,
		"pkgs/b/bad-dup-cve/BUILD.bt": `
package(
    name = "bad-dup-cve",
    version = "1.0.0",
    license = "MIT",
    src = source_spec(
        handler = "https_tarball",
        url = "https://example.invalid/bad-1.0.0.tar.gz",
        hash = "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    ),
    patches = [patch("a.patch", fixes = ["cve-2026-1234", "CVE-2026-1234"])],
    build_cmd = "true",
)
`,
	}

	repoDir, sha1 := commitRepo(t, files, "")

	gitRun := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	// Commit 2: reorder patches.
	reordered := strings.Replace(
		files["pkgs/p/patched/BUILD.bt"],
		"        \"a.patch\",\n        patch(\"b.patch\", fixes = [\"cve-2026-1234\", \"CVE-2026-1235\"]),",
		"        patch(\"b.patch\", fixes = [\"cve-2026-1234\", \"CVE-2026-1235\"]),\n        \"a.patch\",",
		1,
	)
	if err := os.WriteFile(filepath.Join(repoDir, "pkgs/p/patched/BUILD.bt"), []byte(reordered), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun("add", ".")
	gitRun("commit", "-m", "reorder patches")
	sha2 := gitRun("rev-parse", "HEAD")

	// Commit 3: restore order, change patch content.
	if err := os.WriteFile(filepath.Join(repoDir, "pkgs/p/patched/BUILD.bt"), []byte(files["pkgs/p/patched/BUILD.bt"]), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "pkgs/p/patched/a.patch"), []byte(strings.Replace(patchA, "newA", "newA2", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun("add", ".")
	gitRun("commit", "-m", "edit patch content")
	sha3 := gitRun("rev-parse", "HEAD")

	// Commit 4: keep patch content same as sha3, change only fixes metadata -> InputHash MUST NOT change.
	fixesChanged := strings.Replace(files["pkgs/p/patched/BUILD.bt"], `["cve-2026-1234", "CVE-2026-1235"]`, `["CVE-2026-9999"]`, 1)
	if err := os.WriteFile(filepath.Join(repoDir, "pkgs/p/patched/BUILD.bt"), []byte(fixesChanged), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun("add", ".")
	gitRun("commit", "-m", "update patch fixes metadata")
	sha4 := gitRun("rev-parse", "HEAD")

	mgr := repo.NewManager(t.TempDir(), map[string]string{"bomtree": "file://" + filepath.ToSlash(repoDir)})
	host, _ := ParseArch("x86_64")

	evalOne := func(refStr string) (*Node, error) {
		ev := NewEvaluator(mgr, host, host, nil, nil)
		g, err := ev.EvalRefs(ctx, []string{refStr})
		if err != nil {
			return nil, err
		}
		return g.Nodes[g.Roots[0]], nil
	}

	// Plain package has no patches and InputHash matches recomputation with empty slice.
	nPlain, err := evalOne("bomtree@" + sha1 + "#plain")
	if err != nil {
		t.Fatalf("eval plain: %v", err)
	}
	if len(nPlain.Patches) != 0 {
		t.Fatalf("expected no patches on plain, got %+v", nPlain.Patches)
	}
	nPlainEmpty := *nPlain
	nPlainEmpty.Patches = []PatchSpec{}
	nPlainEmpty.InputHash = ""
	if err := nPlainEmpty.ComputeInputHash(nil); err != nil {
		t.Fatal(err)
	}
	if nPlainEmpty.InputHash != nPlain.InputHash {
		t.Fatalf("empty patches slice must match nil InputHash: got %s want %s", nPlainEmpty.InputHash, nPlain.InputHash)
	}

	// Mixed string and patch(..., fixes=...) entries loaded with normalized uppercase Fixes.
	n1, err := evalOne("bomtree@" + sha1 + "#patched")
	if err != nil {
		t.Fatalf("eval patched sha1: %v", err)
	}
	if len(n1.Patches) != 2 || n1.Patches[0].Name != "a.patch" || n1.Patches[1].Name != "b.patch" {
		t.Fatalf("unexpected patches: %+v", n1.Patches)
	}
	if len(n1.Patches[0].Fixes) != 0 {
		t.Fatalf("expected no fixes on a.patch, got %+v", n1.Patches[0].Fixes)
	}
	if len(n1.Patches[1].Fixes) != 2 || n1.Patches[1].Fixes[0] != "CVE-2026-1234" || n1.Patches[1].Fixes[1] != "CVE-2026-1235" {
		t.Fatalf("unexpected normalized fixes on b.patch: %+v", n1.Patches[1].Fixes)
	}
	if n1.Patches[0].Path != "pkgs/p/patched/a.patch" || n1.Patches[0].Content != patchA || !strings.HasPrefix(n1.Patches[0].SHA256, "sha256:") {
		t.Fatalf("unexpected patch[0]: %+v", n1.Patches[0])
	}

	// Reordering patches changes InputHash.
	n2, err := evalOne("bomtree@" + sha2 + "#patched")
	if err != nil {
		t.Fatalf("eval patched sha2: %v", err)
	}
	if n2.InputHash == n1.InputHash {
		t.Fatalf("reordering patches must change InputHash (%s)", n1.InputHash)
	}

	// Modifying patch content changes InputHash.
	n3, err := evalOne("bomtree@" + sha3 + "#patched")
	if err != nil {
		t.Fatalf("eval patched sha3: %v", err)
	}
	if n3.InputHash == n1.InputHash {
		t.Fatalf("editing patch content must change InputHash (%s)", n1.InputHash)
	}

	// Updating only fixes metadata must NOT change InputHash.
	n4, err := evalOne("bomtree@" + sha4 + "#patched")
	if err != nil {
		t.Fatalf("eval patched sha4: %v", err)
	}
	if len(n4.Patches[1].Fixes) != 1 || n4.Patches[1].Fixes[0] != "CVE-2026-9999" {
		t.Fatalf("expected updated fixes on sha4, got %+v", n4.Patches[1].Fixes)
	}
	if n4.InputHash != n3.InputHash {
		t.Fatalf("changing fixes metadata must not change InputHash: sha3=%s sha4=%s", n3.InputHash, n4.InputHash)
	}

	// Callable patches respond to ctx.features.
	nDynOff, err := evalOne("bomtree@" + sha1 + "#dyn")
	if err != nil {
		t.Fatalf("eval dyn default: %v", err)
	}
	if len(nDynOff.Patches) != 0 {
		t.Fatalf("expected no patches when extra=false, got %+v", nDynOff.Patches)
	}
	nDynOn, err := evalOne("bomtree@" + sha1 + "#dyn[extra]")
	if err != nil {
		t.Fatalf("eval dyn[extra]: %v", err)
	}
	if len(nDynOn.Patches) != 1 || nDynOn.Patches[0].Name != "linux.patch" {
		t.Fatalf("expected linux.patch when extra=true, got %+v", nDynOn.Patches)
	}

	// Error cases.
	if _, err := evalOne("bomtree@" + sha1 + "#missing"); err == nil || !strings.Contains(err.Error(), "nope.patch") {
		t.Fatalf("expected missing patch error, got: %v", err)
	}
	for _, tc := range []struct {
		pkg  string
		want string
	}{
		{"bad-trav", "invalid patch path"},
		{"bad-abs", "invalid patch path"},
		{"bad-ext", ".patch"},
		{"bad-dup", "duplicate patch"},
		{"bad-cve", "invalid CVE ID"},
		{"bad-dup-cve", "duplicate CVE ID"},
	} {
		if _, err := evalOne("bomtree@" + sha1 + "#" + tc.pkg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: expected error containing %q, got: %v", tc.pkg, tc.want, err)
		}
	}
}

func TestOutputDepsAndSelectors(t *testing.T) {
	ctx := context.Background()
	host, _ := ParseArch("x86_64")

	files := map[string]string{
		"REPO.bt": "name = \"test\"\n",
		"pkgs/e/extra/BUILD.bt": `package(
    name = "extra",
    version = "1.0",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/extra.tar.gz", hash = "sha256:0000000000000001"),
)
`,
		"pkgs/s/systemd/BUILD.bt": `package(
    name = "systemd",
    version = "263",
    license = "LGPL-2.1-or-later",
    outputs = ["out", "libs", "dev"],
    output_deps = {
        "libs": [],
        "out": ["^libs", "//pkgs/e/extra"],
    },
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/systemd.tar.gz", hash = "sha256:0000000000000002"),
)
`,
		"pkgs/d/dyn/BUILD.bt": `package(
    name = "dyn",
    version = "1.0",
    license = "MIT",
    outputs = ["out", "libs"],
    output_deps = lambda ctx: {
        "libs": [],
        "out": ["^libs"] if ctx.target.os == "linux" else [],
    },
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/dyn.tar.gz", hash = "sha256:0000000000000003"),
)
`,
		"pkgs/m/mesa/BUILD.bt": `package(
    name = "mesa",
    version = "1.0",
    license = "MIT",
    runtime_deps = ["//pkgs/s/systemd^libs"],
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/mesa.tar.gz", hash = "sha256:0000000000000004"),
)
`,
		"pkgs/b/bad-root-out/BUILD.bt": `package(
    name = "bad-root-out",
    version = "1.0",
    license = "MIT",
    runtime_deps = ["//pkgs/s/systemd^nope"],
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/a.tar.gz", hash = "sha256:0000000000000005"),
)
`,
		"pkgs/b/bad-key/BUILD.bt": `package(
    name = "bad-key",
    version = "1.0",
    license = "MIT",
    outputs = ["out", "libs"],
    output_deps = {"nope": []},
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/a.tar.gz", hash = "sha256:0000000000000006"),
)
`,
		"pkgs/b/bad-sib/BUILD.bt": `package(
    name = "bad-sib",
    version = "1.0",
    license = "MIT",
    outputs = ["out", "libs"],
    output_deps = {"out": ["^missing"]},
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/a.tar.gz", hash = "sha256:0000000000000007"),
)
`,
		"pkgs/c/cyc-self/BUILD.bt": `package(
    name = "cyc-self",
    version = "1.0",
    license = "MIT",
    outputs = ["out", "libs"],
    output_deps = {"libs": ["^libs"]},
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/a.tar.gz", hash = "sha256:0000000000000008"),
)
`,
		"pkgs/c/cyc-mutual/BUILD.bt": `package(
    name = "cyc-mutual",
    version = "1.0",
    license = "MIT",
    outputs = ["out", "libs"],
    output_deps = {"out": ["^libs"], "libs": ["^out"]},
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/a.tar.gz", hash = "sha256:0000000000000009"),
)
`,
		"pkgs/d/dup-out/BUILD.bt": `package(
    name = "dup-out",
    version = "1.0",
    license = "MIT",
    outputs = ["out", "libs", "libs"],
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/a.tar.gz", hash = "sha256:0000000000000010"),
)
`,
		"pkgs/s/srcpkg/BUILD.bt": `package(
    name = "srcpkg",
    version = "1.0",
    kind = "source",
    license = "MIT",
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/src.tar.gz", hash = "sha256:0000000000000011"),
)
`,
		"pkgs/b/bad-src-out/BUILD.bt": `package(
    name = "bad-src-out",
    version = "1.0",
    license = "MIT",
    source_deps = ["//pkgs/s/srcpkg^libs"],
    src = source_spec(handler = "https_tarball", url = "https://example.invalid/a.tar.gz", hash = "sha256:0000000000000012"),
)
`,
	}

	repoDir, sha1 := commitRepo(t, files, "v1")
	evalRefs := func(refs ...string) (*Graph, error) {
		mgr := repo.NewManager(t.TempDir(), map[string]string{"bomtree": repoDir})
		ev := NewEvaluator(mgr, host, host, nil, nil)
		return ev.EvalRefs(ctx, refs)
	}

	// 1. Input hash invariance for plain package (no output_deps / non-default selectors).
	gExtra, err := evalRefs("bomtree@" + sha1 + "#extra")
	if err != nil {
		t.Fatalf("eval extra: %v", err)
	}
	if len(gExtra.RootOutputs) != 0 {
		t.Fatalf("expected nil RootOutputs for plain root, got %v", gExtra.RootOutputs)
	}
	extraNode := gExtra.Nodes[gExtra.Roots[0]]
	if len(extraNode.BuildDepOutputs) != 0 || len(extraNode.RuntimeDepOutputs) != 0 || len(extraNode.OutputDeps) != 0 {
		t.Fatalf("plain node should have empty output maps: %+v", extraNode)
	}
	// Verify legacy JSON payload produces identical input_hash.
	legacyRaw, _ := json.Marshal(struct {
		Kind         string                `json:"kind"`
		Package      string                `json:"package"`
		Version      string                `json:"version"`
		HostOS       string                `json:"host_os"`
		HostArch     string                `json:"host_arch"`
		TargetOS     string                `json:"target_os"`
		TargetArch   string                `json:"target_arch"`
		Features     []string              `json:"features,omitempty"`
		Outputs      []string              `json:"outputs,omitempty"`
		Source       SourceSpec            `json:"source"`
		ExtraSources map[string]SourceSpec `json:"extra_sources,omitempty"`
		Patches      []string              `json:"patches,omitempty"`
		BuildDeps    []string              `json:"build_deps,omitempty"`
		RuntimeDeps  []string              `json:"runtime_deps,omitempty"`
		SourceDeps   []string              `json:"source_deps,omitempty"`
		BuildCmd     string                `json:"build_cmd,omitempty"`
		TestCmd      string                `json:"test_cmd,omitempty"`
		Env          map[string]string     `json:"env,omitempty"`
	}{
		Kind:       extraNode.Kind,
		Package:    extraNode.Package,
		Version:    extraNode.Version,
		HostOS:     extraNode.HostOS,
		HostArch:   extraNode.HostArch,
		TargetOS:   extraNode.TargetOS,
		TargetArch: extraNode.TargetArch,
		Outputs:    extraNode.Outputs,
		Source:     extraNode.Source,
	})
	sum := sha256.Sum256(legacyRaw)
	wantLegacyHash := "sha256:" + hex.EncodeToString(sum[:])
	if extraNode.InputHash != wantLegacyHash {
		t.Fatalf("input_hash changed for legacy package: got %s want %s", extraNode.InputHash, wantLegacyHash)
	}

	// 2. Root selector ^libs sets RootOutputs.
	gRootLibs, err := evalRefs("bomtree@" + sha1 + "#systemd^libs")
	if err != nil {
		t.Fatalf("eval systemd^libs: %v", err)
	}
	if got := gRootLibs.RootOutput(0); got != "libs" {
		t.Fatalf("RootOutput(0) = %q, want libs", got)
	}
	sysNode := gRootLibs.Nodes[gRootLibs.Roots[0]]
	if len(sysNode.RuntimeOutputsFor("libs")) != 0 {
		t.Fatalf("expected 0 deps for systemd:libs, got %+v", sysNode.RuntimeOutputsFor("libs"))
	}
	outDeps := sysNode.RuntimeOutputsFor("out")
	if len(outDeps) != 2 || outDeps[0].NodeID != "" || outDeps[0].Output != "libs" || outDeps[1].Output != "out" {
		t.Fatalf("unexpected systemd:out deps: %+v", outDeps)
	}

	// 3. Downstream dep selector mesa -> systemd^libs.
	gMesa, err := evalRefs("bomtree@" + sha1 + "#mesa")
	if err != nil {
		t.Fatalf("eval mesa: %v", err)
	}
	mesaNode := gMesa.Nodes[gMesa.Roots[0]]
	if len(mesaNode.RuntimeDeps) != 1 {
		t.Fatalf("expected 1 runtime dep for mesa, got %v", mesaNode.RuntimeDeps)
	}
	splits := mesaNode.RuntimeDepSplits(mesaNode.RuntimeDeps[0])
	if len(splits) != 1 || splits[0] != "libs" {
		t.Fatalf("expected RuntimeDepSplits=[libs], got %v", splits)
	}

	// 4. Lambda output_deps.
	gDyn, err := evalRefs("bomtree@" + sha1 + "#dyn")
	if err != nil {
		t.Fatalf("eval dyn: %v", err)
	}
	dynNode := gDyn.Nodes[gDyn.Roots[0]]
	if got := dynNode.RuntimeOutputsFor("out"); len(got) != 1 || got[0].NodeID != "" || got[0].Output != "libs" {
		t.Fatalf("unexpected dyn:out deps on linux: %+v", got)
	}

	// 5. Error cases.
	for _, tc := range []struct {
		ref  string
		want string
	}{
		{"bomtree@" + sha1 + "#systemd^nope", "does not declare output"},
		{"bomtree@" + sha1 + "#bad-root-out", "does not declare output"},
		{"bomtree@" + sha1 + "#bad-key", "not a declared output"},
		{"bomtree@" + sha1 + "#bad-sib", "sibling output"},
		{"bomtree@" + sha1 + "#cyc-self", "sibling output cycle"},
		{"bomtree@" + sha1 + "#cyc-mutual", "sibling output cycle"},
		{"bomtree@" + sha1 + "#dup-out", "duplicate output"},
		{"bomtree@" + sha1 + "#bad-src-out", "not permitted on source_deps"},
	} {
		t.Run("err:"+tc.ref, func(t *testing.T) {
			if _, err := evalRefs(tc.ref); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s: expected error containing %q, got: %v", tc.ref, tc.want, err)
			}
		})
	}
}

func TestMetaPackageAndValidation(t *testing.T) {
	ctx := context.Background()
	files := map[string]string{
		"pkgs/g/greetd/BUILD.bt": `
package(
    name = "greetd",
    version = "0.10.3",
    src = source_spec(handler = "https_tarball", url = "https://example.com/greetd.tar.gz", hash = "sha256:0000000000000001"),
    license = "GPL-3.0-only",
)
`,
		"pkgs/d/desktop-labwc/BUILD.bt": `
package(
    name = "desktop-labwc",
    version = "1.0.0",
    kind = "meta",
    license = "MIT",
    description = "Lightweight Labwc desktop bundle",
    runtime_deps = ["//pkgs/g/greetd"],
    build_cmd = "mkdir -p $OUT/out/usr/share/wayland-sessions",
    test_cmd = "test -d /usr/share/wayland-sessions",
)
`,
		"pkgs/d/desktop-pure/BUILD.bt": `
package(
    name = "desktop-pure",
    version = "1.0.0",
    kind = "meta",
    license = "MIT",
    runtime_deps = ["//pkgs/g/greetd"],
)
`,
		"pkgs/b/bad-meta-src/BUILD.bt": `
package(
    name = "bad-meta-src",
    version = "1.0.0",
    kind = "meta",
    src = source_spec(handler = "https_tarball", url = "https://example.com/x.tar.gz", hash = "sha256:0000000000000002"),
    license = "MIT",
)
`,
		"pkgs/b/bad-meta-patch/BUILD.bt": `
package(
    name = "bad-meta-patch",
    version = "1.0.0",
    kind = "meta",
    patches = ["foo.patch"],
    license = "MIT",
)
`,
		"pkgs/b/bad-bin-nosrc/BUILD.bt": `
package(
    name = "bad-bin-nosrc",
    version = "1.0.0",
    kind = "binary",
    license = "MIT",
)
`,
	}

	repoURL, sha := commitRepo(t, files, "v1")
	mgr := repo.NewManager(t.TempDir(), map[string]string{"bomtree": repoURL})
	ev := NewEvaluator(mgr, Platform{OS: "linux", Arch: "x86_64"}, Platform{OS: "linux", Arch: "x86_64"}, nil, nil)

	g, err := ev.EvalRefs(ctx, []string{"bomtree@" + sha + "#desktop-labwc", "bomtree@" + sha + "#desktop-pure"})
	if err != nil {
		t.Fatalf("eval meta packages: %v", err)
	}
	nLabwc := g.Nodes[g.Roots[0]]
	if nLabwc.Kind != "meta" || nLabwc.Source.Handler != "" {
		t.Fatalf("unexpected desktop-labwc node: kind=%q src=%+v", nLabwc.Kind, nLabwc.Source)
	}
	if !nLabwc.HasOutput("out") || len(nLabwc.RuntimeOutputNames()) != 1 || nLabwc.RuntimeOutputNames()[0] != "out" {
		t.Fatalf("expected implicit out output on meta node, got outputs=%v", nLabwc.Outputs)
	}
	if len(nLabwc.RuntimeDeps) != 1 {
		t.Fatalf("expected 1 runtime_dep, got %v", nLabwc.RuntimeDeps)
	}
	nPure := g.Nodes[g.Roots[1]]
	if nPure.Kind != "meta" || nPure.BuildCmd != "" {
		t.Fatalf("unexpected desktop-pure node: %+v", nPure)
	}

	for _, tc := range []struct {
		ref  string
		want string
	}{
		{"bomtree@" + sha + "#bad-meta-src", "must not specify src"},
		{"bomtree@" + sha + "#bad-meta-patch", "must not specify patches"},
		{"bomtree@" + sha + "#bad-bin-nosrc", "src is required"},
	} {
		t.Run(tc.ref, func(t *testing.T) {
			if _, err := ev.EvalRefs(ctx, []string{tc.ref}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s: expected error containing %q, got %v", tc.ref, tc.want, err)
			}
		})
	}
}

func TestSystemDesktopAndDisplayManager(t *testing.T) {
	ws, err := EvalWorkspaceSource("system.bt", []byte(`
system(
    profile = "workstation",
    desktop = "labwc",
    packages = ["bomtree#git"],
)
`))
	if err != nil {
		t.Fatalf("eval single desktop: %v", err)
	}
	if !ws.System.HasDesktop() || len(ws.System.Desktop) != 1 || ws.System.Desktop[0] != "labwc" {
		t.Fatalf("unexpected Desktop: %+v", ws.System)
	}
	if got := ws.System.EffectiveDisplayManager(); got != "greetd" {
		t.Fatalf("EffectiveDisplayManager = %q, want greetd", got)
	}
	if got := ws.System.DisplayManagerServiceName(); got != "greetd.service" {
		t.Fatalf("DisplayManagerServiceName = %q, want greetd.service", got)
	}
	wantRefs := []string{"bomtree#git", "bomtree#desktop-labwc", "bomtree#greetd"}
	if got := ws.System.ResolvedPackages(); strings.Join(got, ",") != strings.Join(wantRefs, ",") {
		t.Fatalf("ResolvedPackages = %v, want %v", got, wantRefs)
	}

	ws2, err := EvalWorkspaceSource("system2.bt", []byte(`
system(
    desktop = ["desktop-labwc", "sway", "custom#desktop-hyprland", "sway"],
    display_manager = "custom#sddm:0.21",
    packages = ["bomtree#vim", "bomtree#desktop-sway"],
)
`))
	if err != nil {
		t.Fatalf("eval multi desktop: %v", err)
	}
	if got := ws2.System.DisplayManagerServiceName(); got != "sddm.service" {
		t.Fatalf("DisplayManagerServiceName = %q, want sddm.service", got)
	}
	wantMulti := []string{"bomtree#vim", "bomtree#desktop-sway", "bomtree#desktop-labwc", "custom#desktop-hyprland", "custom#sddm:0.21"}
	if got := ws2.System.ResolvedPackages(); strings.Join(got, ",") != strings.Join(wantMulti, ",") {
		t.Fatalf("ResolvedPackages = %v, want %v", got, wantMulti)
	}

	wsNone, err := EvalWorkspaceSource("system3.bt", []byte(`
system(
    desktop = "labwc",
    display_manager = "none",
    packages = ["bomtree#git"],
)
`))
	if err != nil {
		t.Fatalf("eval dm=none: %v", err)
	}
	if wsNone.System.EffectiveDisplayManager() != "" || wsNone.System.DisplayManagerServiceName() != "" {
		t.Fatalf("expected empty DM for none, got %+v", wsNone.System)
	}

	for _, bad := range []string{
		`system(desktop = "BAD NAME!")`,
		`system(desktop = [""])`,
		`system(display_manager = "bad dm")`,
		`system(display_manager = 123)`,
	} {
		if _, err := EvalWorkspaceSource("bad.bt", []byte(bad)); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
}


