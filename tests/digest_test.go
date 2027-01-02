package tests

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/contribute-sh/httpsig/pkg/httpsig"
)

// C04 shape collateral: compiles and runs before any pkg/digest build
// exists. Pins the vector inventory and manifest/case files a C04 build
// must turn green, against vectors/rfc9530_digest.json. Self-contained:
// only the merged ErrTypeMismatch sentinel is named (G3/G4).
var _ error = httpsig.ErrTypeMismatch

type c04DigestVector struct {
	Name           string   `json:"name"`
	HeaderName     string   `json:"header_name"`
	Body           string   `json:"body"`
	BodyB64        string   `json:"body_b64"`
	Algorithms     []string `json:"algorithms"`
	ExpectedHeader string   `json:"expected_header"`
	TamperedHeader string   `json:"tampered_header"`
	MustFailVerify bool     `json:"must_fail_verify"`
	FailureReason  string   `json:"failure_reason"`
}

type c04WantVector struct {
	Name          string   `json:"name"`
	HeaderName    string   `json:"header_name"`
	HeaderValue   string   `json:"header_value"`
	Supported     []string `json:"supported"`
	ExpectedAlg   string   `json:"expected_alg"`
	MustFail      bool     `json:"must_fail"`
	FailureReason string   `json:"failure_reason"`
}

type c04VectorFile struct {
	DigestVectors []c04DigestVector `json:"digest_vectors"`
	WantVectors   []c04WantVector   `json:"want_digest_vectors"`
}

type c04Case struct {
	Args   []string `json:"args"`
	Stdin  string   `json:"stdin"`
	Stdout string   `json:"stdout"`
	Stderr *string  `json:"stderr"`
	Exit   int      `json:"exit"`
}

type c04Manifest struct {
	Clause   string   `json:"clause"`
	Required bool     `json:"required"`
	Cases    []string `json:"cases"`
}

type c04Expect struct {
	args   []string
	stdin  string
	stdout string
	stderr *string
	exit   int
}

func c04Assert(t *testing.T, ok bool, format string, args ...any) {
	t.Helper()
	if !ok {
		t.Fatalf(format, args...)
	}
}

func c04ReadJSON(t *testing.T, path string, dst any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	c04Assert(t, err == nil, "read %s: %v", path, err)
	if err := json.Unmarshal(raw, dst); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
}

func c04NameSet(names ...string) map[string]bool {
	set := map[string]bool{}
	for _, n := range names {
		set[n] = true
	}
	return set
}

func TestC04VectorInventory(t *testing.T) {
	var doc c04VectorFile
	c04ReadJSON(t, filepath.Join("..", "vectors", "rfc9530_digest.json"), &doc)
	digestNames := c04NameSet("empty_body_sha256", "empty_body_sha512", "rfc9530_json_hello_world_sha256",
		"rfc9530_json_hello_world_sha512", "rfc9530_json_multi_algorithm", "plain_text_hello_world",
		"binary_payload_both_algs", "negative_tampered_sha256_digest", "negative_non_bytesequence_value",
		"negative_unsupported_alg_only")
	c04Assert(t, len(doc.DigestVectors) == len(digestNames), "digest vectors: got %d, want %d", len(doc.DigestVectors), len(digestNames))
	failures := 0
	for _, v := range doc.DigestVectors {
		c04Assert(t, digestNames[v.Name] && (v.HeaderName == "Content-Digest" || v.HeaderName == "Repr-Digest"),
			"digest vector with unexpected name or header: %+v", v)
		if v.MustFailVerify {
			failures++
			c04Assert(t, v.TamperedHeader != "" && v.FailureReason != "" && v.TamperedHeader != v.ExpectedHeader,
				"vector %s: must_fail_verify needs distinct tampered header and reason", v.Name)
			continue
		}
		c04Assert(t, v.ExpectedHeader != "" && len(v.Algorithms) > 0, "vector %s: positive vector lacks algorithms or expected header", v.Name)
		for _, alg := range v.Algorithms {
			c04Assert(t, alg == "sha-256" || alg == "sha-512", "vector %s: positive vector uses unsupported algorithm %q", v.Name, alg)
		}
		if v.Name == "binary_payload_both_algs" {
			rawBody, err := base64.StdEncoding.DecodeString(v.BodyB64)
			c04Assert(t, v.Body == "" && err == nil && len(rawBody) > 0, "binary vector: body must come only from valid non-empty body_b64 (err=%v)", err)
		}
	}
	c04Assert(t, failures == 3, "must-fail digest vectors: got %d, want 3", failures)
	wantNames := c04NameSet("prefer_sha256_higher_weight", "prefer_sha512_higher_weight",
		"skip_unsupported_select_sha256", "tie_break_by_server_order", "all_zero_weights_rejected",
		"weight_above_10_rejected", "negative_weight_rejected", "type_confusion_string_weight_rejected")
	c04Assert(t, len(doc.WantVectors) == len(wantNames), "want vectors: got %d, want %d", len(doc.WantVectors), len(wantNames))
	failures = 0
	for _, v := range doc.WantVectors {
		c04Assert(t, wantNames[v.Name] && v.HeaderValue != "" && slices.Equal(v.Supported, []string{"sha-256", "sha-512"}),
			"want vector with unexpected name, value, or supported set: %+v", v)
		c04Assert(t, v.HeaderName == "Want-Content-Digest" || v.HeaderName == "Want-Repr-Digest",
			"want vector %s: unexpected header %q", v.Name, v.HeaderName)
		if v.MustFail {
			failures++
			c04Assert(t, v.FailureReason != "", "vector %s: must_fail without a reason", v.Name)
		} else {
			c04Assert(t, v.ExpectedAlg == "sha-256" || v.ExpectedAlg == "sha-512",
				"vector %s: positive vector expects unsupported algorithm %q", v.Name, v.ExpectedAlg)
		}
	}
	c04Assert(t, failures == 4, "must-fail want vectors: got %d, want 4", failures)
}

func TestC04CasesMatchManifestAndVectors(t *testing.T) {
	var doc c04VectorFile
	c04ReadJSON(t, filepath.Join("..", "vectors", "rfc9530_digest.json"), &doc)
	want := map[string]c04Expect{}
	for _, v := range doc.DigestVectors {
		switch {
		case v.Name == "binary_payload_both_algs": // inventory-only: stdin text cannot carry its octets
		case v.MustFailVerify:
			exp := c04Expect{args: []string{"digest", "--verify", v.TamperedHeader}, stdin: v.Body, stdout: "", exit: 1}
			if v.Name == "negative_tampered_sha256_digest" {
				mismatch := "DIGEST_MISMATCH\n"
				exp.stderr = &mismatch
			}
			want[v.Name] = exp
		default:
			args := []string{"digest"}
			for _, alg := range v.Algorithms {
				args = append(args, "--alg", alg)
			}
			want[v.Name] = c04Expect{args: args, stdin: v.Body, stdout: v.ExpectedHeader + "\n", exit: 0}
			if v.Name == "rfc9530_json_hello_world_sha256" {
				want["verify_json_sha256_ok"] = c04Expect{args: []string{"digest", "--verify", v.ExpectedHeader}, stdin: v.Body, stdout: v.ExpectedHeader + "\n", exit: 0}
			}
		}
	}
	for _, v := range doc.WantVectors {
		exp := c04Expect{args: []string{"digest", "--want", v.HeaderValue}, stdin: "", stdout: "", exit: 1}
		if !v.MustFail {
			exp.stdout, exp.exit = v.ExpectedAlg+"\n", 0
		}
		want[v.Name] = exp
	}
	var manifest c04Manifest
	c04ReadJSON(t, filepath.Join("manifest.d", "C04.json"), &manifest)
	c04Assert(t, manifest.Clause == "C04" && manifest.Required && len(manifest.Cases) > 0,
		"C04 manifest must be required and declare cases: %+v", manifest)
	declared := map[string]bool{}
	for _, id := range manifest.Cases {
		name, ok := strings.CutPrefix(id, "C04/")
		c04Assert(t, ok && name != "" && !declared[name], "manifest case id %q is not a unique C04/<name> id", id)
		declared[name] = true
		exp, found := want[name]
		c04Assert(t, found, "manifest case %q names no vector-derived expectation", id)
		var tc c04Case
		c04ReadJSON(t, filepath.Join("cases", "C04", name+".json"), &tc)
		c04Assert(t, slices.Equal(tc.Args, exp.args) && tc.Stdin == exp.stdin && tc.Stdout == exp.stdout && tc.Exit == exp.exit,
			"case %s: got %+v, want args %v stdin %q stdout %q exit %d", id, tc, exp.args, exp.stdin, exp.stdout, exp.exit)
		c04Assert(t, (exp.stderr == nil) == (tc.Stderr == nil) && (exp.stderr == nil || *tc.Stderr == *exp.stderr),
			"case %s: stderr expectation mismatch (got %v, want %v)", id, tc.Stderr, exp.stderr)
	}
	for name := range want {
		c04Assert(t, declared[name], "expected case %q is not declared in the C04 manifest", name)
	}
	c04Assert(t, !declared["binary_payload_both_algs"], "binary vector must stay inventory-only, with no black-box case")
	entries, err := os.ReadDir(filepath.Join("cases", "C04"))
	c04Assert(t, err == nil, "read C04 cases dir: %v", err)
	onDisk := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		onDisk++
		c04Assert(t, declared[strings.TrimSuffix(entry.Name(), ".json")], "case file %s is not declared in the C04 manifest", entry.Name())
	}
	c04Assert(t, onDisk == len(manifest.Cases), "C04 case files on disk: got %d, want %d declared", onDisk, len(manifest.Cases))
}
