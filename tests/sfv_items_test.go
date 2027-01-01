package tests

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/contribute-sh/httpsig/pkg/httpsig"
)

// C02 shape collateral: this file compiles and runs before any
// pkg/sfv build exists. It pins the clause's vector inventory and
// the manifest/case files a C02 build must turn green, against
// the seed-verified data in vectors/rfc9651_sfv.json.
var _ error = httpsig.ErrTypeMismatch

type c02ItemVector struct {
	Name         string `json:"name"`
	Input        string `json:"input"`
	ExpectedType string `json:"expected_type"`
	Canonical    string `json:"canonical"`
	MustFail     bool   `json:"must_fail"`
	ErrorClass   string `json:"error_class"`
}

type c02ConfusionVector struct {
	Name              string `json:"name"`
	Reference         string `json:"reference"`
	Input             string `json:"input"`
	TargetParam       string `json:"target_param"`
	ParseOK           bool   `json:"expected_sfv_parse_ok"`
	TypedCheckFails   bool   `json:"expected_typed_check_fail"`
	ExpectedParamType string `json:"expected_param_type"`
	ActualParamType   string `json:"actual_param_type"`
}

type c02VectorFile struct {
	ItemVectors   []c02ItemVector      `json:"item_vectors"`
	ConfusionVecs []c02ConfusionVector `json:"type_confusion_security_vectors"`
}

type c02Case struct {
	Args   []string `json:"args"`
	Stdin  string   `json:"stdin"`
	Stdout string   `json:"stdout"`
	Exit   int      `json:"exit"`
}

type c02Manifest struct {
	Clause   string   `json:"clause"`
	Required bool     `json:"required"`
	Cases    []string `json:"cases"`
}

func loadC02Vectors(t *testing.T) c02VectorFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "vectors", "rfc9651_sfv.json"))
	if err != nil {
		t.Fatalf("read vectors file: %v", err)
	}
	var doc c02VectorFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal vectors file: %v", err)
	}
	return doc
}

func TestC02ItemVectorInventory(t *testing.T) {
	doc := loadC02Vectors(t)
	if len(doc.ItemVectors) != 29 {
		t.Fatalf("item vectors: got %d, want 29", len(doc.ItemVectors))
	}
	types := map[string]bool{}
	failures := 0
	for _, v := range doc.ItemVectors {
		if v.Name == "" || v.Input == "" {
			t.Fatalf("item vector with empty name or input: %+v", v)
		}
		if v.MustFail {
			failures++
			if v.ErrorClass != "syntax" && v.ErrorClass != "range" {
				t.Fatalf("vector %s: must_fail without syntax/range error_class", v.Name)
			}
			continue
		}
		if v.ExpectedType == "" || v.Canonical == "" {
			t.Fatalf("vector %s: positive vector lacks type or canonical form", v.Name)
		}
		types[v.ExpectedType] = true
	}
	if failures != 10 {
		t.Fatalf("must-fail item vectors: got %d, want 10", failures)
	}
	for _, want := range []string{"integer", "decimal", "string", "token", "bytesequence", "boolean"} {
		if !types[want] {
			t.Fatalf("item vectors do not cover bare item type %q", want)
		}
	}
}

func TestC02TypeConfusionVectorInventory(t *testing.T) {
	doc := loadC02Vectors(t)
	if len(doc.ConfusionVecs) != 8 {
		t.Fatalf("type-confusion vectors: got %d, want 8", len(doc.ConfusionVecs))
	}
	targets := map[string]bool{}
	for _, v := range doc.ConfusionVecs {
		if v.Reference != "CVE-2026-73859" {
			t.Fatalf("vector %s: reference got %q, want CVE-2026-73859", v.Name, v.Reference)
		}
		if !v.ParseOK || !v.TypedCheckFails {
			t.Fatalf("vector %s: must parse and then fail the typed read", v.Name)
		}
		if v.ExpectedParamType == "" || v.ExpectedParamType == v.ActualParamType {
			t.Fatalf("vector %s: expected and actual param types must differ", v.Name)
		}
		targets[v.TargetParam] = true
	}
	for _, want := range []string{"sf", "bs", "req", "created", "key", "keyid"} {
		if !targets[want] {
			t.Fatalf("type-confusion vectors do not cover target param %q", want)
		}
	}
}

func TestC02CasesMatchManifestAndVectors(t *testing.T) {
	doc := loadC02Vectors(t)
	byName := map[string]c02ItemVector{}
	for _, v := range doc.ItemVectors {
		byName[v.Name] = v
	}

	raw, err := os.ReadFile(filepath.Join("manifest.d", "C02.json"))
	if err != nil {
		t.Fatalf("read C02 manifest: %v", err)
	}
	var manifest c02Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("unmarshal C02 manifest: %v", err)
	}
	if manifest.Clause != "C02" || !manifest.Required || len(manifest.Cases) == 0 {
		t.Fatalf("C02 manifest must be required and declare cases: %+v", manifest)
	}

	declared := map[string]bool{}
	for _, id := range manifest.Cases {
		name, ok := strings.CutPrefix(id, "C02/")
		if !ok || name == "" || declared[name] {
			t.Fatalf("manifest case id %q is not a unique C02/<name> id", id)
		}
		declared[name] = true
		vector, found := byName[name]
		if !found {
			t.Fatalf("manifest case %q names no vector in rfc9651_sfv.json", id)
		}
		rawCase, err := os.ReadFile(filepath.Join("cases", "C02", name+".json"))
		if err != nil {
			t.Fatalf("read case %s: %v", id, err)
		}
		var tc c02Case
		if err := json.Unmarshal(rawCase, &tc); err != nil {
			t.Fatalf("unmarshal case %s: %v", id, err)
		}
		wantArgs := []string{"inspect", "--sfv-item", vector.Input}
		if len(tc.Args) != len(wantArgs) || tc.Stdin != "" {
			t.Fatalf("case %s: got args %v, want %v with empty stdin", id, tc.Args, wantArgs)
		}
		for i := range wantArgs {
			if tc.Args[i] != wantArgs[i] {
				t.Fatalf("case %s: got args %v, want %v", id, tc.Args, wantArgs)
			}
		}
		if vector.MustFail {
			if tc.Stdout != "" || tc.Exit != 1 {
				t.Fatalf("case %s: got stdout %q exit %d, want empty stdout exit 1", id, tc.Stdout, tc.Exit)
			}
		} else if tc.Stdout != vector.Canonical+"\n" || tc.Exit != 0 {
			t.Fatalf("case %s: got stdout %q exit %d, want canonical %q exit 0", id, tc.Stdout, tc.Exit, vector.Canonical+"\n")
		}
	}

	entries, err := os.ReadDir(filepath.Join("cases", "C02"))
	if err != nil {
		t.Fatalf("read C02 cases dir: %v", err)
	}
	onDisk := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		onDisk++
		if !declared[strings.TrimSuffix(entry.Name(), ".json")] {
			t.Fatalf("case file %s is not declared in the C02 manifest", entry.Name())
		}
	}
	if onDisk != len(manifest.Cases) {
		t.Fatalf("C02 case files on disk: got %d, want %d declared", onDisk, len(manifest.Cases))
	}
}
