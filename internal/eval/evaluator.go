package eval

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"go.starlark.net/starlark"

	"github.com/bomtree/bomtree-system/internal/ref"
	"github.com/bomtree/bomtree-system/internal/repo"
)

var (
	hashRe = regexp.MustCompile(`^(sha256|blake3):[0-9a-f]{16,128}$`)
)

// PackageDef holds the unevaluated Starlark registration from package(...).
// Callable attributes (build_deps, runtime_deps, output_deps, source_deps, build_cmd, env)
// remain uninvoked until resolved against a concrete ctx.
type PackageDef struct {
	Name         string
	Version      string
	Kind         string
	License      string
	PURL         string
	Homepage     string
	Maintainer   string
	Description  string
	IgnoredCVEs  map[string]string
	PkgDir       string
	Aliases      map[string]string
	Default      bool
	Source       SourceSpec
	ExtraSources starlark.Value
	Patches      starlark.Value
	Features     map[string]FeatureDef
	Outputs      []string
	BuildDeps    starlark.Value
	RuntimeDeps  starlark.Value
	OutputDeps   starlark.Value
	SourceDeps   starlark.Value
	BuildCmd     starlark.Value
	TestCmd      starlark.Value
	Env          starlark.Value
}

// Evaluator evaluates Starlark package graphs purely offline against materialized repo trees.
type Evaluator struct {
	Repos     *repo.Manager
	Host      Platform
	Target    Platform
	Overrides []OverrideRule
	RepoPins  map[string]repo.ResolvedRepo
	// DefaultRevs maps repo aliases to fallback revisions used lazily when a
	// reference specifies no explicit @rev and no RepoPins entry exists.
	DefaultRevs map[string]string

	moduleCache map[string]starlark.StringDict // key: "<commitSHA>:<cleanPath>"
	fileCache   map[string][]*PackageDef       // key: "<commitSHA>:<filePath>"
	resolved    map[string]*Node               // key: Node.ID
	reposUsed   map[string]repo.ResolvedRepo   // key: "<url>@<commitSHA>"
	inProgress  map[string]bool                // active cycle detection stack
	stack       []string
}

// NewEvaluator constructs an Evaluator with sensible defaults.
func NewEvaluator(mgr *repo.Manager, host, target Platform, overrides []OverrideRule, pins map[string]repo.ResolvedRepo) *Evaluator {
	if host.Arch == "" {
		host = HostPlatform()
	}
	if target.Arch == "" {
		target = host
	}
	if pins == nil {
		pins = make(map[string]repo.ResolvedRepo)
	}
	return &Evaluator{
		Repos:       mgr,
		Host:        host,
		Target:      target,
		Overrides:   overrides,
		RepoPins:    pins,
		moduleCache: make(map[string]starlark.StringDict),
		fileCache:   make(map[string][]*PackageDef),
		resolved:    make(map[string]*Node),
		reposUsed:   make(map[string]repo.ResolvedRepo),
		inProgress:  make(map[string]bool),
	}
}

// EvalRefs resolves and evaluates a list of package references into a canonical Build IR Graph.
func (e *Evaluator) EvalRefs(ctx context.Context, rawRefs []string) (*Graph, error) {
	if len(rawRefs) == 0 {
		return nil, fmt.Errorf("no package references provided")
	}

	roots := make([]string, 0, len(rawRefs))
	rootOutputs := make([]string, 0, len(rawRefs))
	hasNonDefaultRootOut := false
	for _, raw := range rawRefs {
		r, err := ref.Parse(raw)
		if err != nil {
			return nil, err
		}
		rr, err := e.resolveRepo(ctx, r.Repo, r.Rev, r.CommitPrefix)
		if err != nil {
			return nil, err
		}
		nodeID, resolvedOut, err := e.resolveTargetWithOutput(ctx, rr, r.Package, r.Version, r.Features, r.Output, e.Host, e.Target, false, nil)
		if err != nil {
			return nil, err
		}
		if resolvedOut != "" {
			if node := e.resolved[nodeID]; node != nil && !node.HasOutput(resolvedOut) {
				return nil, fmt.Errorf("package %q does not declare output %q (available: %s)", node.Package, resolvedOut, availableOutputs(node))
			}
		}
		normOut := resolvedOut
		if normOut == "" {
			normOut = "out"
		}
		if normOut != "out" {
			hasNonDefaultRootOut = true
		}
		roots = append(roots, nodeID)
		rootOutputs = append(rootOutputs, normOut)
	}

	nodesCopy := make(map[string]*Node, len(e.resolved))
	for k, v := range e.resolved {
		nodesCopy[k] = v
	}
	reposCopy := make(map[string]repo.ResolvedRepo, len(e.reposUsed))
	for k, v := range e.reposUsed {
		reposCopy[k] = v
	}

	g := &Graph{
		Roots:     roots,
		Nodes:     nodesCopy,
		Repos:     reposCopy,
		Overrides: append([]OverrideRule(nil), e.Overrides...),
	}
	if hasNonDefaultRootOut {
		g.RootOutputs = rootOutputs
	}
	return g, nil
}

func (e *Evaluator) resolveRepo(ctx context.Context, repoSpec, rev, commitPrefix string) (repo.ResolvedRepo, error) {
	if rev == "" && commitPrefix == "" {
		if pinned, ok := e.RepoPins[repoSpec]; ok {
			e.recordRepo(pinned)
			return pinned, nil
		}
		if _, url, err := e.Repos.ResolveURL(repoSpec); err == nil {
			if pinned, ok := e.RepoPins[url]; ok {
				e.recordRepo(pinned)
				return pinned, nil
			}
		}
		if defRev, ok := e.DefaultRevs[repoSpec]; ok && defRev != "" {
			rr, err := e.Repos.ResolveAndFetch(ctx, repoSpec, defRev, "")
			if err != nil {
				return repo.ResolvedRepo{}, err
			}
			rr.Alias = repoSpec
			if e.RepoPins == nil {
				e.RepoPins = make(map[string]repo.ResolvedRepo)
			}
			e.RepoPins[repoSpec] = rr
			e.recordRepo(rr)
			return rr, nil
		}
		return repo.ResolvedRepo{}, fmt.Errorf("repository %q has no revision and no pin in workspace/lockfile", repoSpec)
	}

	// If a pin exists for the same repo alias/URL and matches any explicit rev/prefix, reuse it.
	if pinned, ok := e.RepoPins[repoSpec]; ok {
		if (rev == "" || pinned.Rev == rev) && (commitPrefix == "" || strings.HasPrefix(pinned.CommitSHA, commitPrefix)) {
			e.recordRepo(pinned)
			return pinned, nil
		}
	}

	rr, err := e.Repos.ResolveAndFetch(ctx, repoSpec, rev, commitPrefix)
	if err != nil {
		return repo.ResolvedRepo{}, err
	}
	e.recordRepo(rr)
	return rr, nil
}

func (e *Evaluator) recordRepo(rr repo.ResolvedRepo) {
	key := rr.URL + "@" + rr.CommitSHA
	e.reposUsed[key] = rr
}

type overrideState struct {
	visited     map[string]bool
	selfApplied map[int]bool
}

func featureModsEqual(a, b []ref.FeatureMod) bool {
	ma := make(map[string]bool, len(a))
	for _, m := range a {
		ma[m.Name] = m.Enabled
	}
	mb := make(map[string]bool, len(b))
	for _, m := range b {
		mb[m.Name] = m.Enabled
	}
	if len(ma) != len(mb) {
		return false
	}
	for k, v := range ma {
		if bv, ok := mb[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

func formatFeatureMods(mods []ref.FeatureMod) string {
	if len(mods) == 0 {
		return ""
	}
	m := make(map[string]bool, len(mods))
	for _, mod := range mods {
		m[mod.Name] = mod.Enabled
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, k := range names {
		if m[k] {
			parts = append(parts, k)
		} else {
			parts = append(parts, "-"+k)
		}
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func (e *Evaluator) matchOverride(repoURL, pkg, reqVersion, resolvedVersion string, aliases map[string]string, selfApplied map[int]bool) (int, OverrideRule, bool) {
	for idx, rule := range e.Overrides {
		if selfApplied[idx] {
			continue
		}
		tr, err := ref.Parse(rule.Target)
		if err != nil {
			continue
		}
		_, targetURL, err := e.Repos.ResolveURL(tr.Repo)
		if err != nil || targetURL != repoURL {
			continue
		}
		if tr.Package != pkg {
			continue
		}
		if tr.Version == "" {
			return idx, rule, true
		}
		if reqVersion != "" && tr.Version == reqVersion {
			return idx, rule, true
		}
		if resolvedVersion != "" && tr.Version == resolvedVersion {
			return idx, rule, true
		}
		if resolvedVersion != "" && aliases != nil {
			if mapped, ok := aliases[tr.Version]; ok && mapped == resolvedVersion {
				return idx, rule, true
			}
		}
	}
	return -1, OverrideRule{}, false
}

func (e *Evaluator) resolveTargetWithOutput(
	ctx context.Context,
	rr repo.ResolvedRepo,
	pkg string,
	reqVersion string,
	featureMods []ref.FeatureMod,
	reqOutput string,
	host Platform,
	target Platform,
	forceSource bool,
	state *overrideState,
) (string, string, error) {
	var selfApplied map[int]bool
	if state != nil {
		selfApplied = state.selfApplied
	}
	// Check override matching against requested (repo, pkg, reqVersion) before loading.
	if ruleIdx, rule, ok := e.matchOverride(rr.URL, pkg, reqVersion, "", nil, selfApplied); ok {
		return e.applyOverride(ctx, ruleIdx, rule, rr, pkg, reqVersion, featureMods, reqOutput, host, target, forceSource, state)
	}

	filePath, err := ref.PackageToFilePath(pkg)
	if err != nil {
		return "", "", err
	}
	defs, err := e.loadPackageFile(rr, filePath)
	if err != nil {
		return "", "", err
	}
	def, err := selectVersion(defs, pkg, reqVersion)
	if err != nil {
		return "", "", err
	}

	// Check override again now that concrete version and aliases are known.
	if ruleIdx, rule, ok := e.matchOverride(rr.URL, pkg, reqVersion, def.Version, def.Aliases, selfApplied); ok {
		return e.applyOverride(ctx, ruleIdx, rule, rr, pkg, def.Version, featureMods, reqOutput, host, target, forceSource, state)
	}

	effectiveKind := def.Kind
	if forceSource {
		if effectiveKind != "source" {
			return "", "", fmt.Errorf("source_dep %s:%s has kind %q, expected \"source\"", pkg, def.Version, effectiveKind)
		}
	}

	resolvedTarget := target
	nodeTargetOS := target.OS
	nodeTargetArch := target.Arch
	if effectiveKind == "source" {
		nodeTargetOS = "any"
		nodeTargetArch = "any"
	}

	features, err := resolveFeatures(def, featureMods)
	if err != nil {
		return "", "", fmt.Errorf("%s:%s: %w", pkg, def.Version, err)
	}

	nodeID := MakeNodeID(rr.URL, rr.CommitSHA, def.Name, def.Version, features, nodeTargetOS, nodeTargetArch)
	if _, exists := e.resolved[nodeID]; exists {
		return nodeID, reqOutput, nil
	}
	if e.inProgress[nodeID] {
		cycle := append(append([]string(nil), e.stack...), nodeID)
		return "", "", fmt.Errorf("dependency cycle detected:\n  %s", strings.Join(cycle, "\n  -> "))
	}

	e.inProgress[nodeID] = true
	e.stack = append(e.stack, nodeID)
	defer func() {
		delete(e.inProgress, nodeID)
		e.stack = e.stack[:len(e.stack)-1]
	}()

	evalCtx := buildContextStruct(def.Name, def.Version, host, resolvedTarget, features)
	thread := e.newPureThread(rr, "eval:"+nodeID)

	buildDepLabels, err := evalStringList(thread, evalCtx, def.BuildDeps, def.Name, "build_deps")
	if err != nil {
		return "", "", err
	}
	runtimeDepLabels, err := evalStringList(thread, evalCtx, def.RuntimeDeps, def.Name, "runtime_deps")
	if err != nil {
		return "", "", err
	}
	outputDepLabels, err := evalStringListDict(thread, evalCtx, def.OutputDeps, def.Name, "output_deps")
	if err != nil {
		return "", "", err
	}
	sourceDepLabels, err := evalStringList(thread, evalCtx, def.SourceDeps, def.Name, "source_deps")
	if err != nil {
		return "", "", err
	}
	buildCmd, err := evalStringValue(thread, evalCtx, def.BuildCmd, def.Name, "build_cmd")
	if err != nil {
		return "", "", err
	}
	testCmd, err := evalStringValue(thread, evalCtx, def.TestCmd, def.Name, "test_cmd")
	if err != nil {
		return "", "", err
	}
	envMap, err := evalStringDict(thread, evalCtx, def.Env, def.Name, "env")
	if err != nil {
		return "", "", err
	}
	extraSources, err := evalExtraSources(thread, evalCtx, def.ExtraSources, def.Name, "extra_srcs")
	if err != nil {
		return "", "", err
	}
	patchDecls, err := evalPatchDecls(thread, evalCtx, def.Patches, def.Name, "patches")
	if err != nil {
		return "", "", err
	}
	var patches []PatchSpec
	if len(patchDecls) > 0 {
		rfs := &repo.RepoFS{Root: rr.TreeDir}
		patches = make([]PatchSpec, 0, len(patchDecls))
		for _, pd := range patchDecls {
			repoRel := path.Join(def.PkgDir, pd.Name)
			raw, readErr := rfs.ReadFile(repoRel)
			if readErr != nil {
				return "", "", fmt.Errorf("%s:%s: reading patch %q (%s): %w", def.Name, def.Version, pd.Name, repoRel, readErr)
			}
			sum := sha256.Sum256(raw)
			patches = append(patches, PatchSpec{
				Name:    pd.Name,
				Path:    repoRel,
				SHA256:  "sha256:" + hex.EncodeToString(sum[:]),
				Fixes:   pd.Fixes,
				Content: string(raw),
			})
		}
	}

	outputs := append([]string(nil), def.Outputs...)
	if (effectiveKind == "binary" || effectiveKind == "meta") && len(outputs) == 0 {
		outputs = []string{"out"}
	}

	// build_deps resolve for the build host platform (host -> host).
	buildDeps, buildDepOutputs, err := e.resolveDepList(ctx, rr, buildDepLabels, host, host, false)
	if err != nil {
		return "", "", fmt.Errorf("%s:%s build_deps: %w", def.Name, def.Version, err)
	}
	// runtime_deps resolve for the target platform (host -> target).
	runtimeDeps, runtimeDepOutputs, err := e.resolveDepList(ctx, rr, runtimeDepLabels, host, resolvedTarget, false)
	if err != nil {
		return "", "", fmt.Errorf("%s:%s runtime_deps: %w", def.Name, def.Version, err)
	}
	// output_deps resolve per declared output split for the target platform (host -> target).
	outputDeps, err := e.resolveOutputDeps(ctx, rr, def.Name, def.Version, outputs, outputDepLabels, host, resolvedTarget)
	if err != nil {
		return "", "", err
	}
	// source_deps are architecture-independent kind="source" packages.
	sourceDeps, _, err := e.resolveDepList(ctx, rr, sourceDepLabels, host, resolvedTarget, true)
	if err != nil {
		return "", "", fmt.Errorf("%s:%s source_deps: %w", def.Name, def.Version, err)
	}

	node := &Node{
		ID:                nodeID,
		Kind:              effectiveKind,
		RepoURL:           rr.URL,
		CommitSHA:         rr.CommitSHA,
		Package:           def.Name,
		Version:           def.Version,
		License:           def.License,
		PURL:              def.PURL,
		Homepage:          def.Homepage,
		Maintainer:        def.Maintainer,
		Description:       def.Description,
		HostOS:            host.OS,
		HostArch:          host.Arch,
		TargetOS:          nodeTargetOS,
		TargetArch:        nodeTargetArch,
		Features:          features,
		Outputs:           outputs,
		Source:            def.Source,
		ExtraSources:      extraSources,
		Patches:           patches,
		BuildDeps:         buildDeps,
		BuildDepOutputs:   buildDepOutputs,
		RuntimeDeps:       runtimeDeps,
		RuntimeDepOutputs: runtimeDepOutputs,
		OutputDeps:        outputDeps,
		SourceDeps:        sourceDeps,
		BuildCmd:          buildCmd,
		TestCmd:           testCmd,
		Env:               envMap,
	}
	if err := node.ComputeInputHash(e.resolved); err != nil {
		return "", "", err
	}

	e.resolved[nodeID] = node
	return nodeID, reqOutput, nil
}

func (e *Evaluator) applyOverride(
	ctx context.Context,
	ruleIdx int,
	rule OverrideRule,
	origRepo repo.ResolvedRepo,
	origPkg, origVersion string,
	origFeatures []ref.FeatureMod,
	reqOutput string,
	host, target Platform,
	forceSource bool,
	state *overrideState,
) (string, string, error) {
	if state == nil {
		state = &overrideState{
			visited:     make(map[string]bool),
			selfApplied: make(map[int]bool),
		}
	}
	origKey := origRepo.URL + "#" + origPkg
	if origVersion != "" {
		origKey += ":" + origVersion
	}
	origKey += formatFeatureMods(origFeatures)
	if state.visited[origKey] {
		return "", "", fmt.Errorf("override loop detected involving %q (rule %q -> %q)", origKey, rule.Target, rule.Replacement)
	}

	repRef, err := ref.Parse(rule.Replacement)
	if err != nil {
		return "", "", fmt.Errorf("invalid override replacement %q: %w", rule.Replacement, err)
	}
	repRepo, err := e.resolveRepo(ctx, repRef.Repo, repRef.Rev, repRef.CommitPrefix)
	if err != nil {
		return "", "", fmt.Errorf("resolving override replacement repo %q: %w", repRef.Repo, err)
	}
	effectiveOut := reqOutput
	if repRef.Output != "" {
		effectiveOut = repRef.Output
	}

	samePkg := repRepo.URL == origRepo.URL && repRef.Package == origPkg
	if tr, parseErr := ref.Parse(rule.Target); parseErr == nil {
		ruleIsIdentity := samePkg &&
			tr.Rev == repRef.Rev &&
			tr.CommitPrefix == repRef.CommitPrefix &&
			tr.Version == repRef.Version &&
			featureModsEqual(tr.Features, repRef.Features) &&
			tr.Output == repRef.Output
		if ruleIsIdentity {
			return "", "", fmt.Errorf("override loop detected involving %q (rule %q -> %q)", origKey, rule.Target, rule.Replacement)
		}
	}

	changed := !samePkg ||
		repRepo.CommitSHA != origRepo.CommitSHA ||
		(repRef.Version != "" && repRef.Version != origVersion) ||
		!featureModsEqual(repRef.Features, origFeatures) ||
		effectiveOut != reqOutput

	state.visited[origKey] = true
	defer delete(state.visited, origKey)
	if samePkg {
		state.selfApplied[ruleIdx] = true
		defer delete(state.selfApplied, ruleIdx)
	}

	nodeID, resolvedOut, err := e.resolveTargetWithOutput(ctx, repRepo, repRef.Package, repRef.Version, repRef.Features, effectiveOut, host, target, forceSource, state)
	if err != nil {
		return "", "", err
	}
	if node, ok := e.resolved[nodeID]; ok && node.OverriddenFrom == "" && changed {
		from := fmt.Sprintf("%s@%s#%s", origRepo.URL, origRepo.CommitSHA, origPkg)
		if origVersion != "" {
			from += ":" + origVersion
		}
		node.OverriddenFrom = from
	}
	return nodeID, resolvedOut, nil
}

func (e *Evaluator) resolveDepList(
	ctx context.Context,
	currentRepo repo.ResolvedRepo,
	rawLabels []string,
	host, target Platform,
	forceSource bool,
) ([]string, map[string][]string, error) {
	if len(rawLabels) == 0 {
		return nil, nil, nil
	}
	seen := make(map[string]bool, len(rawLabels))
	out := make([]string, 0, len(rawLabels))
	depSplitSets := make(map[string]map[string]bool)
	nonDefaultDeps := make(map[string]bool)
	for _, raw := range rawLabels {
		var nodeID, resolvedOut, reqOut string
		var err error
		if strings.HasPrefix(raw, "//") {
			lbl, parseErr := ref.ParseLabel(raw)
			if parseErr != nil {
				return nil, nil, parseErr
			}
			reqOut = lbl.Output
			if forceSource && reqOut != "" {
				return nil, nil, fmt.Errorf("output selector ^%s is not permitted on source_deps (%q)", reqOut, raw)
			}
			nodeID, resolvedOut, err = e.resolveTargetWithOutput(ctx, currentRepo, lbl.Package, lbl.Version, lbl.Features, reqOut, host, target, forceSource, nil)
		} else {
			r, parseErr := ref.Parse(raw)
			if parseErr != nil {
				return nil, nil, fmt.Errorf("invalid dependency %q (expected '//...' label or repo ref): %w", raw, parseErr)
			}
			reqOut = r.Output
			if forceSource && reqOut != "" {
				return nil, nil, fmt.Errorf("output selector ^%s is not permitted on source_deps (%q)", reqOut, raw)
			}
			rr, repoErr := e.resolveRepo(ctx, r.Repo, r.Rev, r.CommitPrefix)
			if repoErr != nil {
				return nil, nil, repoErr
			}
			nodeID, resolvedOut, err = e.resolveTargetWithOutput(ctx, rr, r.Package, r.Version, r.Features, reqOut, host, target, forceSource, nil)
		}
		if err != nil {
			return nil, nil, err
		}
		if resolvedOut != "" {
			if node := e.resolved[nodeID]; node != nil && !node.HasOutput(resolvedOut) {
				return nil, nil, fmt.Errorf("package %q does not declare output %q (available: %s)", node.Package, resolvedOut, availableOutputs(node))
			}
		}
		normOut := resolvedOut
		if normOut == "" {
			normOut = "out"
		}
		if depSplitSets[nodeID] == nil {
			depSplitSets[nodeID] = make(map[string]bool)
		}
		depSplitSets[nodeID][normOut] = true
		if normOut != "out" {
			nonDefaultDeps[nodeID] = true
		}
		if !seen[nodeID] {
			seen[nodeID] = true
			out = append(out, nodeID)
		}
	}
	var depOutputs map[string][]string
	if len(nonDefaultDeps) > 0 {
		depOutputs = make(map[string][]string, len(nonDefaultDeps))
		for depID := range nonDefaultDeps {
			splits := make([]string, 0, len(depSplitSets[depID]))
			for s := range depSplitSets[depID] {
				splits = append(splits, s)
			}
			sort.Strings(splits)
			depOutputs[depID] = splits
		}
	}
	return out, depOutputs, nil
}

func (e *Evaluator) resolveOutputDeps(
	ctx context.Context,
	currentRepo repo.ResolvedRepo,
	pkg, version string,
	outputs []string,
	raw map[string][]string,
	host, target Platform,
) (map[string][]DepRef, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	declared := make(map[string]bool, len(outputs))
	for _, o := range outputs {
		declared[o] = true
	}

	keys := make([]string, 0, len(raw))
	for k := range raw {
		if !declared[k] {
			return nil, fmt.Errorf("%s:%s output_deps: key %q is not a declared output (available: %s)", pkg, version, k, strings.Join(outputs, ", "))
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	resolved := make(map[string][]DepRef, len(keys))
	siblingEdges := make(map[string][]string, len(keys))
	for _, outName := range keys {
		seen := make(map[DepRef]bool)
		deps := make([]DepRef, 0, len(raw[outName]))
		for _, entry := range raw[outName] {
			sibOut, isSib, err := ref.ParseSiblingOutput(entry)
			if err != nil {
				return nil, fmt.Errorf("%s:%s output_deps[%q]: %w", pkg, version, outName, err)
			}
			var dr DepRef
			if isSib {
				if !declared[sibOut] {
					return nil, fmt.Errorf("%s:%s output_deps[%q]: sibling output %q is not declared (available: %s)", pkg, version, outName, sibOut, strings.Join(outputs, ", "))
				}
				dr = DepRef{NodeID: "", Output: sibOut}
				siblingEdges[outName] = append(siblingEdges[outName], sibOut)
			} else {
				var depID, resolvedOut string
				if strings.HasPrefix(entry, "//") {
					lbl, parseErr := ref.ParseLabel(entry)
					if parseErr != nil {
						return nil, fmt.Errorf("%s:%s output_deps[%q]: %w", pkg, version, outName, parseErr)
					}
					depID, resolvedOut, err = e.resolveTargetWithOutput(ctx, currentRepo, lbl.Package, lbl.Version, lbl.Features, lbl.Output, host, target, false, nil)
				} else {
					r, parseErr := ref.Parse(entry)
					if parseErr != nil {
						return nil, fmt.Errorf("%s:%s output_deps[%q]: invalid dependency %q: %w", pkg, version, outName, entry, parseErr)
					}
					rr, repoErr := e.resolveRepo(ctx, r.Repo, r.Rev, r.CommitPrefix)
					if repoErr != nil {
						return nil, fmt.Errorf("%s:%s output_deps[%q]: %w", pkg, version, outName, repoErr)
					}
					depID, resolvedOut, err = e.resolveTargetWithOutput(ctx, rr, r.Package, r.Version, r.Features, r.Output, host, target, false, nil)
				}
				if err != nil {
					return nil, fmt.Errorf("%s:%s output_deps[%q]: %w", pkg, version, outName, err)
				}
				if resolvedOut != "" {
					if node := e.resolved[depID]; node != nil && !node.HasOutput(resolvedOut) {
						return nil, fmt.Errorf("%s:%s output_deps[%q]: package %q does not declare output %q (available: %s)", pkg, version, outName, node.Package, resolvedOut, availableOutputs(node))
					}
				}
				normOut := resolvedOut
				if normOut == "" {
					normOut = "out"
				}
				dr = DepRef{NodeID: depID, Output: normOut}
			}
			if !seen[dr] {
				seen[dr] = true
				deps = append(deps, dr)
			}
		}
		resolved[outName] = deps
	}

	if err := checkSiblingOutputCycles(pkg, version, siblingEdges); err != nil {
		return nil, err
	}
	return resolved, nil
}

func checkSiblingOutputCycles(pkg, version string, edges map[string][]string) error {
	keys := make([]string, 0, len(edges))
	for k := range edges {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	const (
		unvisited = 0
		visiting  = 1
		done      = 2
	)
	state := make(map[string]int, len(edges))
	var stack []string
	var dfs func(cur string) error
	dfs = func(cur string) error {
		state[cur] = visiting
		stack = append(stack, cur)
		for _, nxt := range edges[cur] {
			switch state[nxt] {
			case visiting:
				cycle := append(append([]string(nil), stack...), nxt)
				return fmt.Errorf("%s:%s output_deps: sibling output cycle detected: %s", pkg, version, strings.Join(cycle, " -> "))
			case unvisited:
				if err := dfs(nxt); err != nil {
					return err
				}
			}
		}
		stack = stack[:len(stack)-1]
		state[cur] = done
		return nil
	}
	for _, k := range keys {
		if state[k] == unvisited {
			if err := dfs(k); err != nil {
				return err
			}
		}
	}
	return nil
}

func availableOutputs(n *Node) string {
	if n == nil {
		return ""
	}
	if len(n.Outputs) == 0 {
		if n.Kind == "binary" || n.Kind == "meta" {
			return "out"
		}
		return "(none)"
	}
	return strings.Join(n.Outputs, ", ")
}

func (e *Evaluator) loadPackageFile(rr repo.ResolvedRepo, filePath string) ([]*PackageDef, error) {
	cacheKey := rr.CommitSHA + ":" + filePath
	if defs, ok := e.fileCache[cacheKey]; ok {
		return defs, nil
	}

	rfs := &repo.RepoFS{Root: rr.TreeDir}
	src, err := rfs.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("reading %s from %s@%s: %w", filePath, rr.URL, shortSHA(rr.CommitSHA), err)
	}

	var defs []*PackageDef
	pkgBuiltin := func(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var (
			name        string
			version     string
			srcV        starlark.Value = starlark.None
			extraSrcsV  starlark.Value = starlark.None
			patchesV    starlark.Value = starlark.None
			license     string
			kind                       = "binary"
			aliasesV    starlark.Value = starlark.None
			isDefault                  = false
			purl        string
			homepage    string
			maintainer   string
			description  string
			ignoredCVEsV starlark.Value = starlark.None
			featuresV    starlark.Value = starlark.None
			outputsV     starlark.Value = starlark.None
			buildDepsV   starlark.Value = starlark.None
			runtimeDeps  starlark.Value = starlark.None
			outputDepsV  starlark.Value = starlark.None
			sourceDepsV  starlark.Value = starlark.None
			buildCmdV    starlark.Value = starlark.String("")
			testCmdV     starlark.Value = starlark.String("")
			envV         starlark.Value = starlark.None
		)
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
			"name", &name,
			"version", &version,
			"src?", &srcV,
			"extra_srcs?", &extraSrcsV,
			"patches?", &patchesV,
			"license", &license,
			"kind?", &kind,
			"aliases?", &aliasesV,
			"default?", &isDefault,
			"purl?", &purl,
			"homepage?", &homepage,
			"maintainer?", &maintainer,
			"description?", &description,
			"ignored_cves?", &ignoredCVEsV,
			"features?", &featuresV,
			"outputs?", &outputsV,
			"build_deps?", &buildDepsV,
			"runtime_deps?", &runtimeDeps,
			"output_deps?", &outputDepsV,
			"source_deps?", &sourceDepsV,
			"build_cmd?", &buildCmdV,
			"test_cmd?", &testCmdV,
			"env?", &envV,
		); err != nil {
			return nil, err
		}

		if err := ref.ValidatePackageName(name); err != nil {
			return nil, fmt.Errorf("package(): %w", err)
		}
		if version == "" {
			return nil, fmt.Errorf("package(%q): version must not be empty", name)
		}
		if kind != "binary" && kind != "source" && kind != "meta" {
			return nil, fmt.Errorf("package(%q:%s): invalid kind %q (must be \"binary\", \"source\", or \"meta\")", name, version, kind)
		}
		if license == "" {
			return nil, fmt.Errorf("package(%q:%s): license must not be empty", name, version)
		}
		if homepage != "" {
			u, err := url.Parse(homepage)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return nil, fmt.Errorf("package(%q:%s): invalid homepage %q (must be an http:// or https:// URL)", name, version, homepage)
			}
		}
		if strings.ContainsAny(description, "\r\n") {
			return nil, fmt.Errorf("package(%q:%s): invalid description (must be a single line)", name, version)
		}
		description = strings.TrimSpace(description)
		if kind == "meta" {
			if srcV != nil && srcV != starlark.None {
				return nil, fmt.Errorf("package(%q:%s): kind \"meta\" must not specify src", name, version)
			}
			if patchesV != nil && patchesV != starlark.None {
				return nil, fmt.Errorf("package(%q:%s): kind \"meta\" must not specify patches", name, version)
			}
		} else {
			if srcV == nil || srcV == starlark.None {
				return nil, fmt.Errorf("package(%q:%s): src is required for kind %q", name, version, kind)
			}
		}
		if patchesV != starlark.None {
			if _, isCallable := patchesV.(starlark.Callable); !isCallable {
				if _, err := unpackPatchDecls(fn.Name(), "patches", patchesV); err != nil {
					return nil, fmt.Errorf("package(%q:%s): %w", name, version, err)
				}
			}
		}

		var srcSpec SourceSpec
		if kind != "meta" {
			var err error
			srcSpec, err = unpackSourceSpec(srcV)
			if err != nil {
				return nil, fmt.Errorf("package(%q:%s): %w", name, version, err)
			}
		}
		aliases, err := unpackStringDict(fn.Name(), "aliases", aliasesV)
		if err != nil {
			return nil, err
		}
		rawIgnoredCVEs, err := unpackStringDict(fn.Name(), "ignored_cves", ignoredCVEsV)
		if err != nil {
			return nil, err
		}
		var ignoredCVEs map[string]string
		if len(rawIgnoredCVEs) > 0 {
			ignoredCVEs = make(map[string]string, len(rawIgnoredCVEs))
			for cveID, reason := range rawIgnoredCVEs {
				normID := strings.ToUpper(strings.TrimSpace(cveID))
				if !cveIDRe.MatchString(normID) {
					return nil, fmt.Errorf("package(%q:%s): invalid ignored_cves key %q (expected CVE-YYYY-NNNN...)", name, version, cveID)
				}
				trimmedReason := strings.TrimSpace(reason)
				if trimmedReason == "" {
					return nil, fmt.Errorf("package(%q:%s): ignored_cves[%q] justification must not be empty", name, version, cveID)
				}
				ignoredCVEs[normID] = trimmedReason
			}
		}
		features, err := unpackFeatures(featuresV)
		if err != nil {
			return nil, fmt.Errorf("package(%q:%s): %w", name, version, err)
		}
		outputs, err := unpackStringList(fn.Name(), "outputs", outputsV)
		if err != nil {
			return nil, err
		}
		if (kind == "binary" || kind == "meta") && len(outputs) > 0 {
			seenOut := make(map[string]bool, len(outputs))
			for _, o := range outputs {
				if err := ref.ValidateOutputName(o); err != nil {
					return nil, fmt.Errorf("package(%q:%s): %w", name, version, err)
				}
				if seenOut[o] {
					return nil, fmt.Errorf("package(%q:%s): duplicate output %q", name, version, o)
				}
				seenOut[o] = true
			}
		}

		defs = append(defs, &PackageDef{
			Name:         name,
			Version:      version,
			Kind:         kind,
			License:      license,
			PURL:         purl,
			Homepage:     homepage,
			Maintainer:   maintainer,
			Description:  description,
			IgnoredCVEs:  ignoredCVEs,
			PkgDir:       path.Dir(filePath),
			Aliases:      aliases,
			Default:      isDefault,
			Source:       srcSpec,
			ExtraSources: extraSrcsV,
			Patches:      patchesV,
			Features:     features,
			Outputs:      outputs,
			BuildDeps:    buildDepsV,
			RuntimeDeps:  runtimeDeps,
			OutputDeps:   outputDepsV,
			SourceDeps:   sourceDepsV,
			BuildCmd:     buildCmdV,
			TestCmd:      testCmdV,
			Env:          envV,
		})
		return starlark.None, nil
	}

	pkgFn := starlark.NewBuiltin("package", pkgBuiltin)
	predeclared := baseBuiltins()
	predeclared["package"] = pkgFn

	thread := e.newPureThread(rr, "file:"+filePath)
	thread.SetLocal("bomtree_package_fn", pkgFn)
	if _, err := starlark.ExecFileOptions(pureFileOptions, thread, filePath, src, predeclared); err != nil {
		return nil, fmt.Errorf("evaluating %s: %w", filePath, err)
	}
	if len(defs) == 0 {
		return nil, fmt.Errorf("%s registered no packages", filePath)
	}

	e.fileCache[cacheKey] = defs
	return defs, nil
}

func (e *Evaluator) newPureThread(rr repo.ResolvedRepo, name string) *starlark.Thread {
	loading := make(map[string]bool)
	return &starlark.Thread{
		Name: name,
		Load: func(thread *starlark.Thread, module string) (starlark.StringDict, error) {
			return e.loadModule(rr, module, loading)
		},
	}
}

func (e *Evaluator) loadModule(rr repo.ResolvedRepo, module string, loading map[string]bool) (starlark.StringDict, error) {
	if !strings.HasPrefix(module, "//") {
		return nil, fmt.Errorf("load(%q): only repo-local '//...' loads are permitted", module)
	}
	rel := path.Clean(strings.TrimPrefix(module, "//"))
	if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return nil, fmt.Errorf("load(%q): invalid module path", module)
	}

	key := rr.CommitSHA + ":" + rel
	if globals, ok := e.moduleCache[key]; ok {
		return globals, nil
	}
	if loading[key] {
		return nil, fmt.Errorf("load cycle detected involving %q", module)
	}

	loading[key] = true
	defer delete(loading, key)

	rfs := &repo.RepoFS{Root: rr.TreeDir}
	src, err := rfs.ReadFile(rel)
	if err != nil {
		return nil, fmt.Errorf("load(%q): %w", module, err)
	}

	childThread := &starlark.Thread{
		Name: "load:" + rel,
		Load: func(_ *starlark.Thread, nested string) (starlark.StringDict, error) {
			return e.loadModule(rr, nested, loading)
		},
	}

	// Provide package() in loaded .bt helper modules? No: macros receive/call package
	// via module globals passed from BUILD.bt, OR Starlark resolves builtins in the
	// module where the function is defined. Expose package? Wait: in starlark-go, a
	// macro defined in //lib/go.bt calling package(...) sees //lib/go.bt's predeclared
	// globals — NOT the caller's. So we must pass a thread-local package hook via Load?
	// Even cleaner: store the active recorder on the calling thread via thread.Local().
	predeclared := baseBuiltins()
	predeclared["package"] = starlark.NewBuiltin("package", func(t *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		recorder, ok := t.Local("bomtree_package_fn").(starlark.Callable)
		if !ok || recorder == nil {
			return nil, fmt.Errorf("package() cannot be called during module load")
		}
		return starlark.Call(t, recorder, args, kwargs)
	})

	globals, err := starlark.ExecFileOptions(pureFileOptions, childThread, rel, src, predeclared)
	if err != nil {
		return nil, fmt.Errorf("loading %s: %w", module, err)
	}
	globals.Freeze()
	e.moduleCache[key] = globals
	return globals, nil
}

func validatePatchName(name string) error {
	if name == "" {
		return fmt.Errorf("invalid patch path %q: must not be empty", name)
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\`) || strings.Contains(name, `\`) {
		return fmt.Errorf("invalid patch path %q: must be a relative slash-separated path inside the package directory", name)
	}
	if strings.HasSuffix(name, "/") || name == "." {
		return fmt.Errorf("invalid patch path %q: must refer to a .patch file", name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid patch path %q: must not contain empty, '.' or '..' segments", name)
		}
	}
	if path.Clean(name) != name {
		return fmt.Errorf("invalid patch path %q: must be clean", name)
	}
	if !strings.HasSuffix(name, ".patch") {
		return fmt.Errorf("invalid patch path %q: must end with .patch", name)
	}
	return nil
}
