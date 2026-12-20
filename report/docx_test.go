package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// readDocx unzips the package and returns its parts.
func readDocx(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("not a zip: %v", err)
	}
	parts := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		parts[f.Name] = string(b)
	}
	return parts
}

// Every part Word needs must exist, and each XML part must parse: a report that
// will not open is worse than no export.
func TestDocxPackageIsWellFormed(t *testing.T) {
	raw, err := Docx(Input{
		Title:    "示例任务",
		Goal:     "确认越权",
		Findings: []*db.Node{reportNode(8, "high", "BOLA"), reportNode(9, "critical", "role header")},
		Quality:  map[int64]db.FindingQuality{},
	})
	if err != nil {
		t.Fatalf("Docx: %v", err)
	}
	parts := readDocx(t, raw)
	for _, name := range []string{"[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/styles.xml", "word/_rels/document.xml.rels"} {
		if parts[name] == "" {
			t.Fatalf("missing part %s (have %v)", name, keys(parts))
		}
		dec := xml.NewDecoder(strings.NewReader(parts[name]))
		for {
			_, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("%s is not well-formed XML: %v", name, err)
			}
		}
	}
	doc := parts["word/document.xml"]
	if !strings.Contains(doc, "BOLA") || !strings.Contains(doc, "role header") {
		t.Fatalf("findings missing from the document:\n%s", doc)
	}
	if !strings.Contains(doc, "w:pStyle w:val=\"Heading1\"") || !strings.Contains(doc, "w:pStyle w:val=\"Heading3\"") {
		t.Fatal("heading styles were not emitted")
	}
	if !strings.Contains(doc, "<w:b/>") {
		t.Fatal("bold runs were not emitted")
	}
}

// Target-controlled text reaches the PoC through the report body, so the XML writer
// must escape it rather than producing a broken package.
func TestDocxEscapesTargetText(t *testing.T) {
	raw, err := MarkdownDocx("## Findings\n\n- **PoC**: <script>alert(1)</script> & \"quoted\"\n")
	if err != nil {
		t.Fatalf("MarkdownDocx: %v", err)
	}
	doc := readDocx(t, raw)["word/document.xml"]
	if strings.Contains(doc, "<script>") {
		t.Fatalf("raw markup leaked into the document:\n%s", doc)
	}
	if !strings.Contains(doc, "&lt;script&gt;") || !strings.Contains(doc, "&amp;") {
		t.Fatalf("text was not XML-escaped:\n%s", doc)
	}
	dec := xml.NewDecoder(strings.NewReader(doc))
	for {
		_, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("document is not well-formed after escaping: %v", err)
		}
	}
}

// A fenced block keeps one paragraph per line, so a PoC stays readable instead of
// collapsing into one wrapped sentence.
func TestMarkdownDocxFencedBlocks(t *testing.T) {
	paras := markdownBody("intro\n\n```\nGET /api/users/2 HTTP/1.1\nCookie: a=b\n```\n\noutro\n")
	var code []string
	for _, p := range paras {
		if p.style == "Code" {
			code = append(code, p.text)
		}
	}
	if len(code) != 2 || code[0] != "GET /api/users/2 HTTP/1.1" || code[1] != "Cookie: a=b" {
		t.Fatalf("code block flattened: %#v", code)
	}
	if paras[len(paras)-1].text != "outro" {
		t.Fatalf("trailing paragraph lost: %#v", paras)
	}
}

// Two source lines of one paragraph join with a space, as Markdown renders them.
func TestMarkdownBodyJoinsParagraphLines(t *testing.T) {
	paras := markdownBody("first line\nsecond line\n\n# Heading\n")
	if len(paras) != 2 {
		t.Fatalf("paras = %#v", paras)
	}
	if paras[0].text != "first line second line" || paras[0].style != "" {
		t.Fatalf("paragraph = %#v", paras[0])
	}
	if paras[1].style != "Heading1" || paras[1].text != "Heading" {
		t.Fatalf("heading = %#v", paras[1])
	}
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
