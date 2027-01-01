package tests

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/contribute-sh/httpsig/pkg/httpsig"
)

// C03 shape collateral: this file compiles and runs before any
// pkg/sfv build exists. It pins the clause's vector inventory and
// the manifest/case files a C03 build must turn green, against
// the seed-verified data in vectors/rfc9651_sfv.json. It stays
// self-contained: the only library symbol it names is the merged
// ErrTypeMismatch sentinel (G3/G4).
var _ error = httpsig.ErrTypeMismatch

type c03ContainerVector struct {
	Name       string `json:"name"`
	Input      string `json:"input"`
	Canonical  string `json:"canonical"`
	MustFail   bool   `json:"must_fail"`
	ErrorClass string `json:"error_class"`
}

type c03VectorFile struct {
	ListVectors []c03ContainerVector `json:"list_vectors"`
	DictVectors []c03ContainerVector `json:"dictionary_vectors"`
}

type c03Case struct {
	Args   []string `json:"args"`
	Stdin  string   `json:"stdin"`
	Stdout string   `json:"stdout"`
	Exit   int      `json:"exit"`
}

type c03Manifest struct {
	Clause   string   `json:"clause"`
	Required bool     `json:"required"`
	Cases    []string `json:"cases"`
}

type c03Expect struct {
	flag   string
	input  string
	stdout string
	exit   int
}

func loadC03Vectors(t *testing.T) c03VectorFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "vectors", "rfc9651_sfv.json"))
	if err != nil {
		t.Fatalf("read vectors file: %v", err)
	}
	var doc c03VectorFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal vectors file: %v", err)
	}
	return doc
}

func checkC03VectorSet(t *testing.T, label string, got []c03ContainerVector, wantNames []string) int {
	t.Helper()
	if len(got) != len(wantNames) {
		t.Fatalf("%s vectors: got %d, want %d", label, len(got), len(wantNames))
	}
	want := map[string]bool{}
	for _, name := range wantNames {
		want[name] = true
	}
	failures := 0
	for _, v := range got {
		if v.Name == "" || v.Input == "" || !want[v.Name] {
			t.Fatalf("%s vector with unexpected name or empty input: %+v", label, v)
		}
		if v.MustFail {
			failures++
			if v.ErrorClass != "syntax" || v.Canonical != "" {
				t.Fatalf("vector %s: must_fail needs syntax error_class and no canonical form", v.Name)
			}
			continue
		}
		if v.Canonical == "" {
			t.Fatalf("vector %s: positive vector lacks canonical form", v.Name)
		}
	}
	return failures
}

func TestC03ContainerVectorInventory(t *testing.T) {
	doc := loadC03Vectors(t)
	listFailures := checkC03VectorSet(t, "list", doc.ListVectors, []string{
		"list_tokens",
		"list_with_inner_list_and_params",
		"list_empty_inner_list",
		"list_trailing_comma_rejected",
		"list_unclosed_inner_list",
	})
	dictFailures := checkC03VectorSet(t, "dictionary", doc.DictVectors, []string{
		"dict_basic_and_implicit_true",
		"dict_signature_input_canonical",
		"dict_duplicate_key_last_wins",
		"dict_uppercase_key_rejected",
		"dict_trailing_comma_rejected",
	})
	if listFailures != 2 || dictFailures != 2 {
		t.Fatalf("must-fail vectors: got %d list + %d dictionary, want 2 + 2", listFailures, dictFailures)
	}
	for _, v := range doc.DictVectors {
		if v.Name == "dict_duplicate_key_last_wins" && v.Canonical != "b=2, a=3" {
			t.Fatalf("duplicate-key vector: got canonical %q, want %q (last occurrence wins and orders last)", v.Canonical, "b=2, a=3")
		}
	}
}

func TestC03CasesMatchManifestAndVectors(t *testing.T) {
	doc := loadC03Vectors(t)
	want := map[string]c03Expect{}
	for _, v := range doc.ListVectors {
		exp := c03Expect{flag: "--sfv-list", input: v.Input, stdout: "", exit: 1}
		if !v.MustFail {
			exp.stdout, exp.exit = v.Canonical+"\n", 0
		}
		want[v.Name] = exp
	}
	for _, v := range doc.DictVectors {
		exp := c03Expect{flag: "--sfv-dict", input: v.Input, stdout: "", exit: 1}
		if !v.MustFail {
			exp.stdout, exp.exit = v.Canonical+"\n", 0
		}
		want[v.Name] = exp
	}
	// Clause-derived empty-container cases: no vector covers empty
	// input, so their expectations are pinned here directly.
	want["list_empty_input"] = c03Expect{flag: "--sfv-list", input: "", stdout: "\n", exit: 0}
	want["dict_empty_input"] = c03Expect{flag: "--sfv-dict", input: "", stdout: "\n", exit: 0}

	raw, err := os.ReadFile(filepath.Join("manifest.d", "C03.json"))
	if err != nil {
		t.Fatalf("read C03 manifest: %v", err)
	}
	var manifest c03Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("unmarshal C03 manifest: %v", err)
	}
	if manifest.Clause != "C03" || !manifest.Required || len(manifest.Cases) == 0 {
		t.Fatalf("C03 manifest must be required and declare cases: %+v", manifest)
	}

	declared := map[string]bool{}
	for _, id := range manifest.Cases {
		name, ok := strings.CutPrefix(id, "C03/")
		if !ok || name == "" || declared[name] {
			t.Fatalf("manifest case id %q is not a unique C03/<name> id", id)
		}
		declared[name] = true
		exp, found := want[name]
		if !found {
			t.Fatalf("manifest case %q names no vector or empty-input expectation", id)
		}
		rawCase, err := os.ReadFile(filepath.Join("cases", "C03", name+".json"))
		if err != nil {
			t.Fatalf("read case %s: %v", id, err)
		}
		var tc c03Case
		if err := json.Unmarshal(rawCase, &tc); err != nil {
			t.Fatalf("unmarshal case %s: %v", id, err)
		}
		wantArgs := []string{"inspect", exp.flag, exp.input}
		if len(tc.Args) != len(wantArgs) || tc.Stdin != "" {
			t.Fatalf("case %s: got args %v, want %v with empty stdin", id, tc.Args, wantArgs)
		}
		for i := range wantArgs {
			if tc.Args[i] != wantArgs[i] {
				t.Fatalf("case %s: got args %v, want %v", id, tc.Args, wantArgs)
			}
		}
		if tc.Stdout != exp.stdout || tc.Exit != exp.exit {
			t.Fatalf("case %s: got stdout %q exit %d, want stdout %q exit %d", id, tc.Stdout, tc.Exit, exp.stdout, exp.exit)
		}
	}
	for name := range want {
		if !declared[name] {
			t.Fatalf("expected case %q is not declared in the C03 manifest", name)
		}
	}

	entries, err := os.ReadDir(filepath.Join("cases", "C03"))
	if err != nil {
		t.Fatalf("read C03 cases dir: %v", err)
	}
	onDisk := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		onDisk++
		if !declared[strings.TrimSuffix(entry.Name(), ".json")] {
			t.Fatalf("case file %s is not declared in the C03 manifest", entry.Name())
		}
	}
	if onDisk != len(manifest.Cases) {
		t.Fatalf("C03 case files on disk: got %d, want %d declared", onDisk, len(manifest.Cases))
	}
}
