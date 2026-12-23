// Command artex-skills manages ARTEX's skill lock file and transactional
// skill installation. It is intentionally a small operator tool; the HTTP API
// exposes the same manifest and verification primitives to the panel.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Autumn-27/artex/internal/skillpack"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "manifest":
		return runManifest(args[1:])
	case "verify":
		return runVerify(args[1:])
	case "install":
		return runInstall(args[1:])
	case "help", "-h", "--help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", args[0])
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `artex-skills — deterministic skill manifests and transactional installs

Usage:
  artex-skills manifest -root DIR [-out FILE] [-check]
  artex-skills verify   -root DIR [-manifest FILE]
  artex-skills install  -root DIR -name NAME -from DIR [-overwrite] [-manifest FILE]

Commands:
  manifest  Build skills.lock.json from the current skill tree.
            -check verifies the existing lock instead of writing it.
  verify    Report missing, extra and hash-mismatched files. Exit 1 on drift.
  install   Atomically install a staged skill directory; with -manifest, verify
            the staged skill against the manifest entry first.
`)
}

func runManifest(args []string) int {
	fs := flag.NewFlagSet("manifest", flag.ContinueOnError)
	root := fs.String("root", "skills", "skill root directory")
	out := fs.String("out", "", "output manifest path (default ROOT/skills.lock.json)")
	check := fs.Bool("check", false, "verify the existing manifest instead of writing it")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	m, err := skillpack.Build(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "build manifest:", err)
		return 1
	}
	if *out == "" {
		*out = filepath.Join(*root, skillpack.ManifestName)
	}
	if *check {
		loaded, err := skillpack.ReadFile(*out)
		if err != nil {
			fmt.Fprintln(os.Stderr, "read manifest:", err)
			return 1
		}
		report := skillpack.Verify(*root, loaded)
		printJSON(report)
		if !report.OK {
			return 1
		}
		return 0
	}
	if err := skillpack.WriteFile(*out, m); err != nil {
		fmt.Fprintln(os.Stderr, "write manifest:", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "wrote %s (%d skills)\n", *out, len(m.Skills))
	return 0
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	root := fs.String("root", "skills", "skill root directory")
	manifest := fs.String("manifest", "", "manifest path (default ROOT/skills.lock.json)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *manifest == "" {
		*manifest = filepath.Join(*root, skillpack.ManifestName)
	}
	m, err := skillpack.ReadFile(*manifest)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read manifest:", err)
		return 1
	}
	report := skillpack.Verify(*root, m)
	printJSON(report)
	if !report.OK {
		return 1
	}
	return 0
}

func runInstall(args []string) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	root := fs.String("root", "skills", "skill root directory")
	name := fs.String("name", "", "skill directory name")
	from := fs.String("from", "", "staged skill directory (moved into place)")
	overwrite := fs.Bool("overwrite", false, "replace an existing skill with rollback")
	manifestPath := fs.String("manifest", "", "optional manifest to verify the staged skill against")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *name == "" || *from == "" {
		fmt.Fprintln(os.Stderr, "-name and -from are required")
		return 2
	}
	if *manifestPath != "" {
		if err := verifyStagedSkill(*manifestPath, *name, *from); err != nil {
			fmt.Fprintln(os.Stderr, "manifest verification:", err)
			return 1
		}
	}
	res, err := skillpack.Commit(*root, *name, *from, skillpack.CommitOptions{Overwrite: *overwrite})
	if err != nil {
		fmt.Fprintln(os.Stderr, "install:", err)
		return 1
	}
	printJSON(res)
	return 0
}

func verifyStagedSkill(manifestPath, name, dir string) error {
	m, err := skillpack.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	var want *skillpack.Skill
	for i := range m.Skills {
		if m.Skills[i].Name == name {
			want = &m.Skills[i]
			break
		}
	}
	if want == nil {
		return fmt.Errorf("skill %q is not in %s", name, manifestPath)
	}
	actual, err := skillpack.HashSkill(dir)
	if err != nil {
		return err
	}
	// A staged directory may not be named after the skill it installs as.
	// Verify under the requested name; HashSkill uses the directory basename.
	actual.Name = name
	report := skillpack.Compare(
		skillpack.Manifest{Skills: []skillpack.Skill{*want}},
		skillpack.Manifest{Skills: []skillpack.Skill{actual}},
	)
	if !report.OK {
		b, _ := json.Marshal(report)
		return fmt.Errorf("staged skill does not match manifest: %s", b)
	}
	return nil
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
