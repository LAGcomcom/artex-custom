package report

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// synthPDFFont builds a valid TrueType font in memory: six glyphs, a character
// map covering a Latin letter, a CJK ideograph and a composite glyph that stands
// in for an accented letter. The export's font path needs a real sfnt to walk,
// and a shipped test font would be a binary blob in the repository.
func synthPDFFont() []byte {
	simple := func(top int16) []byte {
		var b bytes.Buffer
		b.Write(i16(1))          // one contour
		b.Write(i16(0))          // xMin
		b.Write(i16(0))          // yMin
		b.Write(i16(600))        // xMax
		b.Write(i16(top))        // yMax
		b.Write(u16(2))          // endPoints[0]
		b.Write(u16(0))          // instructionLength
		b.Write([]byte{1, 1, 1}) // on-curve, int16 deltas
		for _, v := range []int16{0, 300, 300} {
			b.Write(i16(v))
		}
		for _, v := range []int16{0, 0, top} {
			b.Write(i16(v))
		}
		return b.Bytes()
	}
	composite := func(parts ...int) []byte {
		var b bytes.Buffer
		b.Write(i16(-1)) // a composite glyph
		b.Write(i16(0))
		b.Write(i16(0))
		b.Write(i16(600))
		b.Write(i16(700))
		for i, gid := range parts {
			flags := uint16(0x0001 | 0x0002) // args are words, args are x/y offsets
			if i < len(parts)-1 {
				flags |= 0x0020 // more components follow
			}
			b.Write(u16(flags))
			b.Write(u16(uint16(gid)))
			b.Write(i16(0))
			b.Write(i16(0))
		}
		return b.Bytes()
	}

	glyphs := [][]byte{
		nil, // .notdef stays empty
		simple(700),
		simple(600),
		simple(700),
		nil, // an unused glyph: the subset must leave it out
		composite(1, 2),
	}
	var glyf []byte
	loca := make([]byte, 2*(len(glyphs)+1))
	for gid, g := range glyphs {
		binary.BigEndian.PutUint16(loca[2*gid:], uint16(len(glyf)/2))
		glyf = append(glyf, g...)
		for len(glyf)%4 != 0 {
			glyf = append(glyf, 0)
		}
	}
	binary.BigEndian.PutUint16(loca[2*len(glyphs):], uint16(len(glyf)/2))

	// cmap format 4: one segment per character, idDelta only.
	type seg struct {
		ch  uint16
		gid uint16
	}
	segs := make([]seg, 0, 100)
	// Printable ASCII all lands on glyph 1, so the footer and every report line
	// have a glyph to encode with; the accented letter and the ideograph get
	// their own ids, and the composite one is what the subsetter must expand.
	for c := uint16(0x20); c <= 0x7E; c++ {
		segs = append(segs, seg{c, 1})
	}
	segs = append(segs, seg{0x00E9, 5}, seg{0x4E2D, 3}, seg{0xFFFF, 0})
	var cm bytes.Buffer
	cm.Write(u16(4))
	cm.Write(u16(0)) // length, patched below
	cm.Write(u16(0)) // language
	cm.Write(u16(uint16(2 * len(segs))))
	cm.Write(u16(4)) // searchRange, unused by the parser
	cm.Write(u16(1)) // entrySelector
	cm.Write(u16(0)) // rangeShift
	for _, s := range segs {
		cm.Write(u16(s.ch))
	}
	cm.Write(u16(0)) // reservedPad
	for _, s := range segs {
		cm.Write(u16(s.ch))
	}
	for _, s := range segs {
		cm.Write(u16(s.gid - s.ch))
	}
	for range segs {
		cm.Write(u16(0)) // idRangeOffset: resolve through idDelta
	}
	sub := cm.Bytes()
	binary.BigEndian.PutUint16(sub[2:], uint16(len(sub)))

	var cmap bytes.Buffer
	cmap.Write(u16(0))  // version
	cmap.Write(u16(1))  // one encoding record
	cmap.Write(u16(3))  // Windows
	cmap.Write(u16(1))  // Unicode BMP
	cmap.Write(u32(12)) // subtable offset
	cmap.Write(sub)

	head := make([]byte, 54)
	binary.BigEndian.PutUint32(head[0:], 0x00010000)
	binary.BigEndian.PutUint32(head[12:], 0x5F0F3CF5)
	binary.BigEndian.PutUint16(head[18:], 1000) // unitsPerEm
	binary.BigEndian.PutUint16(head[40:], 700)
	binary.BigEndian.PutUint16(head[42:], 700)
	binary.BigEndian.PutUint16(head[50:], 0) // short loca

	hhea := make([]byte, 36)
	binary.BigEndian.PutUint32(hhea[0:], 0x00010000)
	binary.BigEndian.PutUint16(hhea[4:], 800)
	binary.BigEndian.PutUint16(hhea[6:], 0xFF38) // -200
	binary.BigEndian.PutUint16(hhea[34:], uint16(len(glyphs)))

	maxp := make([]byte, 32)
	binary.BigEndian.PutUint32(maxp[0:], 0x00010000)
	binary.BigEndian.PutUint16(maxp[4:], uint16(len(glyphs)))

	var hmtx bytes.Buffer
	for range glyphs {
		hmtx.Write(u16(600))
		hmtx.Write(i16(0))
	}

	name := []byte("SynthPDF")
	var nameTable bytes.Buffer
	nameTable.Write(u16(0))      // format
	nameTable.Write(u16(1))      // one record
	nameTable.Write(u16(6 + 12)) // string offset
	nameTable.Write(u16(3))      // platform: Windows
	nameTable.Write(u16(1))      // encoding: Unicode BMP
	nameTable.Write(u16(0x0409)) // language: en-US
	nameTable.Write(u16(6))      // name id 6: PostScript name
	nameTable.Write(u16(uint16(len(name) * 2)))
	nameTable.Write(u16(0))
	for _, r := range name {
		nameTable.Write(u16(uint16(r)))
	}

	return assembleSFNT([]namedTable{
		{tag: "cmap", data: cmap.Bytes()},
		{tag: "glyf", data: glyf},
		{tag: "head", data: head},
		{tag: "hhea", data: hhea},
		{tag: "hmtx", data: hmtx.Bytes()},
		{tag: "loca", data: loca},
		{tag: "maxp", data: maxp},
		{tag: "name", data: nameTable.Bytes()},
	})
}

func u16(v uint16) []byte { b := make([]byte, 2); binary.BigEndian.PutUint16(b, v); return b }
func u32(v uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }
func i16(v int16) []byte  { b := make([]byte, 2); binary.BigEndian.PutUint16(b, uint16(v)); return b }

// useSynthFont points the export at a font it can always find.
func useSynthFont(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "synth.ttf")
	if err := os.WriteFile(path, synthPDFFont(), 0o600); err != nil {
		t.Fatalf("write font: %v", err)
	}
	t.Setenv("ARTEX_PDF_FONT", path)
}

func pdfTestPayload(name, summary string) []byte {
	return []byte("{\"name\":\"" + name + "\",\"severity\":\"critical\",\"summary\":\"" + summary + "\",\"evidence\":{\"poc\":\"curl -F f=@s.jsp http://t/x\"}}")
}

// pdfObjects parses the file the way a viewer does: through the cross-reference
// table. An offset that does not land on "N 0 obj" is a corrupt file, and that
// is the failure mode a hand-written writer actually has.
func pdfObjects(t *testing.T, data []byte) map[int][]byte {
	t.Helper()
	if !bytes.HasPrefix(data, []byte("%PDF-1.")) {
		t.Fatalf("missing PDF header: %q", data[:min(16, len(data))])
	}
	if !bytes.HasSuffix(bytes.TrimSpace(data), []byte("%%EOF")) {
		t.Fatal("missing end-of-file marker")
	}
	start := bytes.LastIndex(data, []byte("startxref"))
	if start < 0 {
		t.Fatal("missing startxref")
	}
	fields := strings.Fields(string(data[start:]))
	if len(fields) < 2 {
		t.Fatalf("unreadable startxref: %q", data[start:])
	}
	xrefAt, err := strconv.Atoi(fields[1])
	if err != nil || xrefAt <= 0 || xrefAt >= len(data) {
		t.Fatalf("startxref points outside the file: %v", err)
	}
	rest := string(data[xrefAt:])
	if !strings.HasPrefix(rest, "xref") {
		t.Fatalf("startxref does not land on the xref table: %q", rest[:min(20, len(rest))])
	}
	lines := strings.Split(rest, "\n")
	parts := strings.Fields(lines[1])
	if len(parts) != 2 {
		t.Fatalf("unreadable xref header: %q", lines[1])
	}
	count, _ := strconv.Atoi(parts[1])
	out := map[int][]byte{}
	for id := 1; id < count; id++ {
		entry := lines[id+2] // lines[2] is the free entry for object 0
		off, err := strconv.Atoi(strings.TrimSpace(entry[:min(10, len(entry))]))
		if err != nil {
			t.Fatalf("xref entry %d is not a number: %q", id, entry)
		}
		want := fmt.Sprintf("%d 0 obj", id)
		if !bytes.HasPrefix(data[off:], []byte(want)) {
			t.Fatalf("xref entry %d points at %q, not %q", id, data[off:min(off+20, len(data))], want)
		}
		end := bytes.Index(data[off:], []byte("endobj"))
		if end < 0 {
			t.Fatalf("object %d never closes", id)
		}
		out[id] = bytes.TrimSpace(data[off+len(want) : off+end])
	}
	return out
}

// inflate returns a stream object's decoded bytes.
func inflateStream(t *testing.T, body []byte) []byte {
	t.Helper()
	at := bytes.Index(body, []byte("stream\n"))
	if at < 0 {
		t.Fatalf("object is not a stream: %q", body[:min(40, len(body))])
	}
	raw := body[at+len("stream\n"):]
	raw = bytes.TrimSuffix(raw, []byte("\nendstream"))
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("inflate: %v", err)
	}
	decoded, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("inflate: %v", err)
	}
	return decoded
}

func TestPDFEmbedsASubsetAndKeepsCJK(t *testing.T) {
	useSynthFont(t)
	in := Input{
		Title:       "A report with 中文",
		Goal:        "prove the upload reaches code execution",
		GeneratedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		AssetCounts: map[string]int{"domain": 2},
		Findings:    []*db.Node{{ID: 1, Payload: pdfTestPayload("Upload RCE", "Post a payload and it runs. 中文摘要 café")}},
	}
	pdf, err := PDF(in)
	if err != nil {
		t.Fatalf("PDF: %v", err)
	}
	objs := pdfObjects(t, pdf)

	font := ""
	for _, body := range objs {
		if bytes.Contains(body, []byte("/Subtype /Type0")) {
			font = string(body)
		}
	}
	if font == "" {
		t.Fatal("no Type0 font object")
	}
	if !strings.Contains(font, "/Encoding /Identity-H") || !strings.Contains(font, "/ToUnicode 7 0 R") {
		t.Fatalf("font object is not an Identity-H Type0 font: %s", font)
	}

	// The embedded file must be a font, must carry the glyphs the report used,
	// and must leave out the ones it did not.
	embedded := inflateStream(t, objs[6])
	if _, err := parseSFNT(embedded); err != nil {
		t.Fatalf("embedded font does not parse: %v", err)
	}
	face, err := parsePDFFace(embedded)
	if err != nil {
		t.Fatalf("embedded font has no metrics: %v", err)
	}
	if face.numGlyphs != 6 {
		t.Fatalf("glyph count changed: %d", face.numGlyphs)
	}
	if len(face.glyph(3)) == 0 {
		t.Error("the CJK glyph the report used is missing from the subset")
	}
	if len(face.glyph(4)) != 0 {
		t.Error("an unused glyph survived the subset")
	}
	if len(face.glyph(5)) == 0 || len(face.glyph(1)) == 0 || len(face.glyph(2)) == 0 {
		t.Error("a composite glyph or one of its components was dropped")
	}

	tounicode := string(inflateStream(t, objs[7]))
	if !strings.Contains(tounicode, "<4E2D>") {
		t.Error("the ToUnicode map does not carry the CJK character, so the text cannot be copied out")
	}

	pages := string(objs[2])
	if !strings.Contains(pages, "/Type /Pages") {
		t.Fatalf("object 2 is not the page tree: %s", pages)
	}
	if strings.Count(pages, " 0 R") == 0 {
		t.Fatalf("page tree has no kids: %s", pages)
	}
	sawPage := false
	for _, body := range objs {
		if bytes.Contains(body, []byte("/Type /Page ")) {
			sawPage = true
		}
	}
	if !sawPage {
		t.Fatal("no page object")
	}
}

func TestPDFPagesBreakAndFootersCount(t *testing.T) {
	useSynthFont(t)
	var md strings.Builder
	md.WriteString("# Long report\n\n")
	for i := 0; i < 220; i++ {
		fmt.Fprintf(&md, "- Finding %d: the same sentence again and again so the page fills up and breaks. 中文也要能断开。\n", i)
	}
	pdf, err := MarkdownPDF(md.String())
	if err != nil {
		t.Fatalf("MarkdownPDF: %v", err)
	}
	objs := pdfObjects(t, pdf)
	pages := string(objs[2])
	var n int
	if _, err := fmt.Sscanf(pages[strings.Index(pages, "/Count ")+7:], "%d", &n); err != nil {
		t.Fatalf("page tree has no count: %s", pages)
	}
	if n < 2 {
		t.Fatalf("a 220-line report fitted on %d page(s); wrapping or page breaks are broken", n)
	}
	footers := 0
	for _, body := range objs {
		if !bytes.Contains(body, []byte("stream\n")) {
			continue
		}
		if strings.Contains(string(inflateStream(t, body)), " Tf 0.45 g") {
			footers++
		}
	}
	if footers != n {
		t.Errorf("footer count %d does not match page count %d", footers, n)
	}
}

func TestPDFWrapBreaksChineseWithoutSpaces(t *testing.T) {
	cells := make([]pdfCell, 0, 40)
	for _, r := range strings.Repeat("中文换行测试", 8) {
		cells = append(cells, pdfCell{r: r, w: 10})
	}
	lines := wrapCells(cells, 100) // ten characters per line
	if len(lines) != 5 {
		t.Fatalf("48 CJK characters at ten per line gave %d line(s)", len(lines))
	}
	kept := 0
	for _, ln := range lines {
		kept += len(ln.cells)
	}
	if kept != len(cells) {
		t.Errorf("wrapping lost characters: %d of %d", kept, len(cells))
	}
	for i, ln := range lines {
		w := 0.0
		for _, c := range ln.cells {
			w += c.w
		}
		if w > 100.5 {
			t.Errorf("line %d overflows the column: %.1f", i, w)
		}
	}
}

func TestPDFWithoutAFontSaysWhichSetting(t *testing.T) {
	t.Setenv("ARTEX_PDF_FONT", filepath.Join(t.TempDir(), "absent.ttf"))
	_, err := MarkdownPDF("# x\n\ntext\n")
	if err == nil {
		t.Fatal("a missing font produced a PDF")
	}
	if !strings.Contains(err.Error(), "ARTEX_PDF_FONT") {
		t.Fatalf("the error does not name the setting: %v", err)
	}
}

// TestPDFWithTheHostFont is the real-world check: a report in Chinese, exported
// with whatever Unicode face this host has, must stay small (a subset, not the
// whole 8-20 MB face) and must carry the characters.
func TestPDFWithTheHostFont(t *testing.T) {
	t.Setenv("ARTEX_PDF_FONT", "")
	face, err := pdfReportFace()
	if err != nil {
		t.Skipf("no host font: %v", err)
	}
	if _, ok := face.cmap['中']; !ok {
		t.Skipf("%s carries no CJK", face.path)
	}
	in := Input{
		Title:       "渗透测试报告",
		Goal:        "验证上传点能否执行命令",
		GeneratedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Findings:    []*db.Node{{ID: 1, Payload: pdfTestPayload("Upload RCE", "上传即执行，返回了 id 的输出。")}},
	}
	pdf, err := PDF(in)
	if err != nil {
		t.Fatalf("PDF: %v", err)
	}
	objs := pdfObjects(t, pdf)
	if len(pdf) > 900*1024 {
		t.Errorf("the export is %d bytes: the font was embedded whole, not subsetted", len(pdf))
	}
	tounicode := string(inflateStream(t, objs[7]))
	if !strings.Contains(tounicode, "<6E17>") {
		t.Error("the ToUnicode map is missing the Chinese characters the report used")
	}
}
