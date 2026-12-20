package report

// Renders the report Markdown as a PDF: A4, one embedded Unicode font, the same
// block model the Word export walks, so the three deliverables stay one document
// in three shapes. No PDF library and no headless browser.

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// PDF renders the same report as a PDF document, with a risk-score chart under
// the title: the one view a client asks for before reading any finding.
func PDF(in Input) ([]byte, error) {
	return markdownPDFChart(Markdown(in), nz(in.Title, "Penetration Test Report"), riskChart(in))
}

// MarkdownPDF converts the report Markdown subset to a PDF file.
func MarkdownPDF(md string) ([]byte, error) {
	return markdownPDF(md, "Penetration Test Report")
}

func markdownPDF(md, title string) ([]byte, error) {
	return markdownPDFChart(md, title, nil)
}

// markdownPDFChart renders the body, optionally with a bar chart under the
// first heading and a contents page whose numbers come from the final layout.
// The two added pages are built from the document itself: no caller supplies a
// page number that could disagree with the body.
func markdownPDFChart(md, title string, chart *pdfChartSpec) ([]byte, error) {
	face, err := pdfReportFace()
	if err != nil {
		return nil, err
	}
	body := markdownBody(md)

	// First pass: where every heading lands without a contents page but with the
	// chart, because the chart moves everything below it down the page.
	probe := newPDFLayout(face)
	probe.placeBody(body, chart)
	probe.flushPage()
	marks := probe.marks
	bodyPages := len(probe.pages)

	// Short reports do not need a contents page (HTML makes the same call).
	var toc []para
	tocPages := 0
	if bodyPages >= 2 && countTOCEntries(marks) >= 3 {
		tocPages = measureTOCPages(face, marks, 0)
		for i := 0; i < 2; i++ {
			toc = pdfContentsParas(marks, tocPages)
			if next := measureTOCPages(face, marks, tocPages); next == tocPages {
				break
			} else {
				tocPages = next
			}
		}
		toc = pdfContentsParas(marks, tocPages)
	}

	layout := newPDFLayout(face)
	for _, p := range toc {
		layout.block(p)
	}
	if len(toc) > 0 {
		layout.flushPage() // the body starts on its own page
	}
	layout.placeBody(body, chart)
	layout.flushPage()
	// The footer is drawn by the writer, after the subset was chosen, so its
	// characters are claimed here or they would render as blank boxes.
	layout.claimFooter(title)
	return writePDF(subsetFace(face, layout.usedRunes()), layout, title), nil
}

// placeBody lays the report paragraphs, with the chart under the first
// level-1 heading. A body without one gets the chart on its own page first.
func (l *pdfLayout) placeBody(body []para, chart *pdfChartSpec) {
	if chart == nil {
		for _, p := range body {
			l.block(p)
		}
		return
	}
	inserted := false
	for _, p := range body {
		l.block(p)
		if !inserted && p.style == "Heading1" {
			l.barChart(chart)
			inserted = true
		}
	}
	if !inserted {
		l.barChart(chart)
		l.flushPage()
		for _, p := range body {
			l.block(p)
		}
	}
}

// countTOCEntries limits the contents page to headings a reader can scan.
func countTOCEntries(marks []pdfHeadingMark) int {
	n := 0
	for i, m := range marks {
		if i == 0 && m.level == 1 {
			continue // the report title is the page itself, not an entry
		}
		if m.level <= 3 {
			n++
		}
	}
	return n
}

// pdfContentsParas is the contents page: every heading the report wrote, with
// the page each one landed on plus the pages the contents itself occupies. The
// list is capped: a report with 300 findings needs an index, not a contents page
// that is longer than the findings.
func pdfContentsParas(marks []pdfHeadingMark, offset int) []para {
	const maxEntries = 60
	var out []para
	out = append(out, para{style: "Heading2", text: "Contents"})
	skippedTitle := false
	entries := 0
	skipped := 0
	for _, m := range marks {
		if m.level == 1 && !skippedTitle {
			skippedTitle = true
			continue
		}
		if m.level > 3 {
			continue
		}
		if entries >= maxEntries {
			skipped++
			continue
		}
		indent := ""
		switch m.level {
		case 2:
			indent = "    "
		case 3:
			indent = "        "
		}
		out = append(out, para{text: fmt.Sprintf("%s%s  ......  %d", indent, m.text, m.page+offset)})
		entries++
	}
	if skipped > 0 {
		out = append(out, para{text: fmt.Sprintf("    ... and %d more headings", skipped)})
	}
	return out
}

// measureTOCPages lays the contents out on its own to learn how many pages it
// takes; that count shifts every body page number, so it is measured first.
func measureTOCPages(face *pdfFace, marks []pdfHeadingMark, offset int) int {
	l := newPDFLayout(face)
	for _, p := range pdfContentsParas(marks, offset) {
		l.block(p)
	}
	l.flushPage()
	return len(l.pages)
}

// pdfBar is one row of a bar chart. Value is already the number the label
// describes; the bar length is relative to the largest value.
type pdfBar struct {
	Label string
	Value int
}

// pdfChartSpec is one chart placed under the report title.
type pdfChartSpec struct {
	Title string
	Bars  []pdfBar
}

// barChart places a small horizontal bar chart at the current cursor.
func (l *pdfLayout) barChart(c *pdfChartSpec) {
	if c == nil {
		return
	}
	l.block(para{style: "Heading3", text: c.Title, noMark: true})
	if len(c.Bars) == 0 {
		l.block(para{text: "No confirmed findings to plot."})
		return
	}
	maxValue := 0
	for _, b := range c.Bars {
		if b.Value > maxValue {
			maxValue = b.Value
		}
	}
	const labelWidth = 95.0
	const valueWidth = 40.0
	barMax := pdfPageW - 2*pdfMarginX - labelWidth - valueWidth - 12
	for _, b := range c.Bars {
		l.need(15)
		top := l.y
		baseline := pdfPageH - pdfMarginTop - top - 9
		line := pdfLine{y: baseline, size: 9}
		label := truncateRunes(b.Label, 22)
		if gids, _ := l.glyphRun(label, 9); len(gids) > 0 {
			line.runs = append(line.runs, pdfPlaced{x: pdfMarginX, gids: gids})
		}
		barW := 0.0
		if maxValue > 0 {
			barW = barMax * float64(b.Value) / float64(maxValue)
		}
		line.rects = append(line.rects, pdfRect{x: pdfMarginX + labelWidth, y: baseline - 1.5, w: barW, h: 9, gray: 0.72})
		if gids, _ := l.glyphRun(strconv.Itoa(b.Value), 9); len(gids) > 0 {
			line.runs = append(line.runs, pdfPlaced{x: pdfMarginX + labelWidth + barW + 6, gids: gids})
		}
		l.cur = append(l.cur, line)
		l.y = top + 15
	}
	l.y += 6
}

func truncateRunes(s string, max int) string {
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	return string(rs[:max-1]) + "…"
}

// pdfFontCandidates is where a Unicode face is looked for, best first: a plain
// TrueType with CJK coverage, then the common collections. A deployment whose
// fonts live elsewhere sets ARTEX_PDF_FONT.
var pdfFontCandidates = []string{
	`C:\Windows\Fonts\SourceHanSansCN-Normal.ttf`,
	`C:\Windows\Fonts\msyh.ttc`,
	`C:\Windows\Fonts\simhei.ttf`,
	`C:\Windows\Fonts\Deng.ttf`,
	`C:\Windows\Fonts\simsun.ttc`,
	`C:\Windows\Fonts\arial.ttf`,
	"/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
	"/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
	"/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
	"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
	"/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
	"/System/Library/Fonts/PingFang.ttc",
	"/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
	"/Library/Fonts/Arial Unicode.ttf",
}

// ErrNoPDFFont reports that nothing could be embedded: the installation has no
// Unicode font and ARTEX_PDF_FONT is unset. The panel turns it into a message
// that names the setting, because no retry will fix it.
var ErrNoPDFFont = errors.New("report: no font to embed in the PDF")

// pdfReportFace resolves the face an export embeds. The error names the setting,
// because an operator on a font-less image can only fix it from the outside.
func pdfReportFace() (*pdfFace, error) {
	if p := strings.TrimSpace(os.Getenv("ARTEX_PDF_FONT")); p != "" {
		f, err := loadPDFFace(p)
		if err != nil {
			return nil, fmt.Errorf("report: ARTEX_PDF_FONT=%s: %w", p, err)
		}
		return f, nil
	}
	var lastErr error
	for _, p := range pdfFontCandidates {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		f, err := loadPDFFace(p)
		if err != nil {
			lastErr = err
			continue
		}
		return f, nil
	}
	if lastErr != nil {
		return nil, fmt.Errorf("%w: %v; set ARTEX_PDF_FONT to a .ttf or .ttc with Unicode coverage", ErrNoPDFFont, lastErr)
	}
	return nil, fmt.Errorf("%w; set ARTEX_PDF_FONT to a .ttf or .ttc with Unicode coverage", ErrNoPDFFont)
}

// Page geometry, in points: A4 with 2 cm margins, the shape the Word export uses.
const (
	pdfPageW      = 595.276
	pdfPageH      = 841.890
	pdfMarginX    = 56.693
	pdfMarginTop  = 56.693
	pdfMarginFoot = 70.866 // leaves room for the page footer
	pdfFooterY    = 34.0
	pdfFooterSize = 8.0
)

// pdfStyle is one block style's vertical rhythm and text size.
type pdfStyle struct {
	size    float64
	leading float64
	before  float64
	after   float64
	bold    bool
	indent  float64
}

func pdfStyleFor(style string) pdfStyle {
	switch style {
	case "Heading1":
		return pdfStyle{size: 19, leading: 25, before: 4, after: 10, bold: true}
	case "Heading2":
		return pdfStyle{size: 14, leading: 20, before: 15, after: 6, bold: true}
	case "Heading3":
		return pdfStyle{size: 11.6, leading: 16, before: 12, after: 4, bold: true}
	case "Bullet":
		return pdfStyle{size: 10.5, leading: 15.5, after: 3, indent: 15}
	case "Code":
		return pdfStyle{size: 8.6, leading: 11.4, indent: 8}
	default:
		return pdfStyle{size: 10.5, leading: 15.5, after: 6}
	}
}

// pdfPlaced is one run of text at a fixed position: an x, a width (for a code
// tint) and the glyph ids the subset must carry.
type pdfPlaced struct {
	x, width float64
	gids     []uint16
	code     bool
}

type pdfLine struct {
	y     float64 // baseline, PDF coordinates (origin bottom-left)
	size  float64
	bold  bool
	runs  []pdfPlaced
	rects []pdfRect // bars behind the text, drawn before it
}

// pdfRect is one filled rectangle on a page: a chart bar. Gray is 0 (black) to
// 1 (white), matching the PDF grey colour operator.
type pdfRect struct {
	x, y, w, h float64
	gray       float64
}

// pdfHeadingMark is one heading the layout placed, with the page it landed on.
// The contents page is built from these, so it cannot disagree with the body.
type pdfHeadingMark struct {
	level int
	text  string
	page  int
}

type pdfLayout struct {
	face  *pdfFace
	pages [][]pdfLine
	cur   []pdfLine
	y     float64 // distance from the top margin to the next line's top
	used  map[rune]bool
	marks []pdfHeadingMark
}

func newPDFLayout(f *pdfFace) *pdfLayout { return &pdfLayout{face: f, used: map[rune]bool{}} }

// usedRunes is the character set an export touched, in a stable order so the
// subset is byte-identical across runs of the same report.
func (l *pdfLayout) usedRunes() []rune {
	out := make([]rune, 0, len(l.used))
	for r := range l.used {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// claimFooter marks every rune the page footer prints.
func (l *pdfLayout) claimFooter(title string) {
	for _, s := range []string{title, "Page 0123456789/"} {
		for _, r := range s {
			if _, ok := l.face.cmap[r]; ok {
				l.used[r] = true
			}
		}
	}
}

func (l *pdfLayout) flushPage() {
	if len(l.cur) == 0 && len(l.pages) > 0 {
		return
	}
	l.pages = append(l.pages, l.cur)
	l.cur = nil
	l.y = 0
}

// need opens a new page when the next block would cross the footer.
func (l *pdfLayout) need(h float64) {
	if l.y+h > pdfPageH-pdfMarginTop-pdfMarginFoot && len(l.cur) > 0 {
		l.flushPage()
	}
}

// block places one paragraph, wrapping its inline runs to the text column.
func (l *pdfLayout) block(p para) {
	st := pdfStyleFor(p.style)
	width := pdfPageW - 2*pdfMarginX - st.indent
	lines := wrapCells(l.cells(p.text, st.size), width)
	if len(lines) == 0 {
		return
	}
	l.need(st.before + float64(len(lines))*st.leading + st.after)
	l.y += st.before
	for i, ln := range lines {
		l.need(st.leading)
		if i == 0 && !p.noMark && strings.HasPrefix(p.style, "Heading") {
			level := int(p.style[len(p.style)-1] - '0')
			l.marks = append(l.marks, pdfHeadingMark{level: level, text: p.text, page: len(l.pages) + 1})
		}
		top := l.y
		line := pdfLine{y: pdfPageH - pdfMarginTop - top - st.size, size: st.size, bold: st.bold}
		x := pdfMarginX + st.indent
		if p.style == "Bullet" {
			// The bullet hangs in the indent; the text keeps the column edge. A
			// font without U+2022 gets a hyphen rather than a blank box.
			mark := "•"
			if _, ok := l.face.cmap['•']; !ok {
				mark = "-"
			}
			gids, _ := l.glyphRun(mark, st.size)
			line.runs = append(line.runs, pdfPlaced{x: x - 10, gids: gids})
		}
		if p.style == "Code" {
			// One tinted band per source line, so a PoC keeps its own spaces.
			gids, w := l.glyphRun(p.text, st.size)
			if len(gids) > 0 {
				line.runs = append(line.runs, pdfPlaced{x: x, width: w, gids: gids, code: true})
			}
		} else {
			for _, run := range ln.runsFor() {
				gids, w := l.glyphRun(run.text, st.size)
				if len(gids) == 0 {
					continue
				}
				line.runs = append(line.runs, pdfPlaced{x: x, width: w, gids: gids, code: run.code})
				x += w
			}
		}
		l.cur = append(l.cur, line)
		l.y = top + st.leading
	}
	l.y += st.after
}

// glyphRun encodes text to glyph ids and returns its width in points.
func (l *pdfLayout) glyphRun(text string, size float64) ([]uint16, float64) {
	gids := make([]uint16, 0, len(text))
	w := 0.0
	for _, r := range text {
		if r == '\t' {
			sp := l.advanceOf(' ', size)
			for n := 4 - len(gids)%4; n > 0; n-- {
				gids = append(gids, l.gidOf(' '))
				w += sp
			}
			continue
		}
		gid := l.gidOf(r)
		gids = append(gids, gid)
		w += l.widthOf(gid, size)
	}
	return gids, w
}

// gidOf maps a rune to a glyph, recording what the subset must include.
func (l *pdfLayout) gidOf(r rune) uint16 {
	if gid, ok := l.face.cmap[r]; ok {
		l.used[r] = true
		return gid
	}
	if r == '\n' || r == '\r' {
		return l.gidOf(' ')
	}
	// Control characters and anything the face does not cover: the replacement
	// keeps the layout honest about where a character was, and keeps the text
	// extractable as "?" instead of vanishing.
	l.used['?'] = true
	return l.face.cmap['?']
}

func (l *pdfLayout) widthOf(gid uint16, size float64) float64 {
	adv := float64(l.face.unitsPerEm) / 2
	if int(gid) < len(l.face.advance) && l.face.advance[gid] != 0 {
		adv = float64(l.face.advance[gid])
	}
	return adv * size / float64(l.face.unitsPerEm)
}

func (l *pdfLayout) advanceOf(r rune, size float64) float64 {
	gid, ok := l.face.cmap[r]
	if !ok {
		gid = l.face.cmap['?']
	}
	return l.widthOf(gid, size)
}

// pdfCell is one character with the style it carries.
type pdfCell struct {
	r    rune
	w    float64
	bold bool
	code bool
}

func (l *pdfLayout) cells(text string, size float64) []pdfCell {
	out := make([]pdfCell, 0, len(text))
	for _, run := range inlineRuns(text) {
		for _, r := range run.text {
			out = append(out, pdfCell{r: r, w: l.advanceOf(r, size), bold: run.bold, code: run.code})
		}
	}
	return out
}

// pdfWrapLine is one wrapped line of cells.
type pdfWrapLine struct {
	cells []pdfCell
}

// runsFor merges a wrapped line back into style runs.
func (ln pdfWrapLine) runsFor() []run {
	var out []run
	for _, c := range ln.cells {
		if n := len(out); n > 0 && out[n-1].code == c.code && out[n-1].bold == c.bold {
			out[n-1].text += string(c.r)
			continue
		}
		out = append(out, run{text: string(c.r), bold: c.bold, code: c.code})
	}
	return out
}

// wrapCells breaks cells into lines at the last break opportunity, or between
// CJK characters where running text has no space to offer. A word wider than the
// column is broken at the column edge rather than overflowing it.
func wrapCells(cells []pdfCell, width float64) []pdfWrapLine {
	var out []pdfWrapLine
	cur := make([]pdfCell, 0, 64)
	w := 0.0
	lastBreak := -1
	for _, c := range cells {
		if c.r == '\n' {
			out = append(out, pdfWrapLine{cells: trimCells(cur)})
			cur, w, lastBreak = cur[:0], 0, -1
			continue
		}
		if w+c.w > width && len(cur) > 0 {
			cut := len(cur)
			if lastBreak > 0 {
				cut = lastBreak
			}
			out = append(out, pdfWrapLine{cells: trimCells(cur[:cut])})
			rest := append([]pdfCell(nil), cur[cut:]...)
			cur, w, lastBreak = rest, 0, -1
			for _, r := range rest {
				w += r.w
			}
		}
		cur = append(cur, c)
		w += c.w
		if c.r == ' ' || c.r == '\t' || c.r == '-' || c.r == ',' || c.r == ';' || isCJK(c.r) {
			lastBreak = len(cur)
		}
	}
	if len(trimCells(cur)) > 0 {
		out = append(out, pdfWrapLine{cells: trimCells(cur)})
	}
	return out
}

func trimCells(cells []pdfCell) []pdfCell {
	for len(cells) > 0 && (cells[0].r == ' ' || cells[0].r == '\t') {
		cells = cells[1:]
	}
	for len(cells) > 0 && (cells[len(cells)-1].r == ' ' || cells[len(cells)-1].r == '\t') {
		cells = cells[:len(cells)-1]
	}
	return cells
}

// isCJK reports whether a rune may break a line on either side, which is how
// Chinese text wraps without spaces.
func isCJK(r rune) bool {
	switch {
	case r >= 0x2E80 && r <= 0x9FFF, // radicals through CJK unified ideographs
		r >= 0xA000 && r <= 0xA4CF,
		r >= 0xAC00 && r <= 0xD7AF, // Hangul
		r >= 0xF900 && r <= 0xFAFF,
		r >= 0xFF00 && r <= 0xFF60: // fullwidth forms
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// PDF writer
// ---------------------------------------------------------------------------

// pdfObject is one indirect object body, without "N 0 obj" and "endobj".
type pdfObject []byte

func writePDF(sub *pdfSubset, layout *pdfLayout, title string) []byte {
	face := sub.face
	objs := []pdfObject{
		[]byte("<< /Type /Catalog /Pages 2 0 R >>"),
		nil, // pages tree, written once the page ids are known
		[]byte(fmt.Sprintf("<< /Type /Font /Subtype /Type0 /BaseFont /%s /Encoding /Identity-H /DescendantFonts [4 0 R] /ToUnicode 7 0 R >>", face.psName)),
		[]byte(fmt.Sprintf("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /%s /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor 5 0 R /DW 1000 /W [%s] /CIDToGIDMap /Identity >>",
			face.psName, widthArray(sub.widths, face.unitsPerEm))),
		[]byte(fmt.Sprintf("<< /Type /FontDescriptor /FontName /%s /Flags 4 /FontBBox [%d %d %d %d] /ItalicAngle 0 /Ascent %d /Descent %d /CapHeight %d /StemV 80 /FontFile2 6 0 R >>",
			face.psName, face.bbox[0], face.bbox[1], face.bbox[2], face.bbox[3],
			scaleWidth(face.ascent, face.unitsPerEm), scaleWidth(face.descent, face.unitsPerEm), scaleWidth(face.capHeight, face.unitsPerEm))),
		streamObject(sub.file, "/Length1 "+strconv.Itoa(len(sub.file))),
		streamObject(toUnicodeCMap(sub.encode), ""),
	}
	pageIDs := make([]int, 0, len(layout.pages))
	total := len(layout.pages)
	for i, lines := range layout.pages {
		cid := len(objs) + 2 // the stream that follows this page object
		objs = append(objs,
			[]byte(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.3f %.3f] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>",
				pdfPageW, pdfPageH, cid)),
			streamObject(pageContent(sub, lines, i+1, total, title), ""),
		)
		pageIDs = append(pageIDs, cid-1)
	}
	kids := make([]string, len(pageIDs))
	for i, id := range pageIDs {
		kids[i] = strconv.Itoa(id) + " 0 R"
	}
	objs[1] = []byte(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(pageIDs)))

	var buf bytes.Buffer
	buf.WriteString("%PDF-1.7\n")
	buf.WriteString("%\xE2\xE3\xCF\xD3\n") // marks the file as binary for transfer tools
	offsets := make([]int, len(objs)+1)
	for i, body := range objs {
		offsets[i+1] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n", i+1)
		buf.Write(body)
		buf.WriteString("\nendobj\n")
	}
	xref := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", len(objs)+1)
	buf.WriteString("0000000000 65535 f \n")
	for _, off := range offsets[1:] {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return buf.Bytes()
}

// widthArray writes the /W entry: one advance per kept glyph, in 1000ths of an em.
func widthArray(widths map[uint16]uint16, unitsPerEm int) string {
	gids := make([]int, 0, len(widths))
	for gid := range widths {
		gids = append(gids, int(gid))
	}
	sort.Ints(gids)
	var b strings.Builder
	for _, gid := range gids {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%d [%d]", gid, scaleWidth(int(widths[uint16(gid)]), unitsPerEm))
	}
	return b.String()
}

// scaleWidth converts font units to the 1000-unit em a PDF font uses.
func scaleWidth(adv, unitsPerEm int) int {
	if unitsPerEm <= 0 {
		unitsPerEm = 1000
	}
	return adv * 1000 / unitsPerEm
}

func streamObject(data []byte, extra string) pdfObject {
	var z bytes.Buffer
	zw, _ := zlib.NewWriterLevel(&z, zlib.BestCompression)
	_, _ = zw.Write(data)
	_ = zw.Close()
	head := fmt.Sprintf("<< /Length %d /Filter /FlateDecode", z.Len())
	if extra != "" {
		head += " " + extra
	}
	head += " >>"
	out := make(pdfObject, 0, len(head)+z.Len()+32)
	out = append(out, []byte(head+"\nstream\n")...)
	out = append(out, z.Bytes()...)
	out = append(out, []byte("\nendstream")...)
	return out
}

// pageContent draws one page: code tints first, then the text, then the footer.
func pageContent(sub *pdfSubset, lines []pdfLine, page, total int, title string) []byte {
	var b bytes.Buffer
	for _, ln := range lines {
		for _, rect := range ln.rects {
			if rect.w <= 0 || rect.h <= 0 {
				continue
			}
			fmt.Fprintf(&b, "q %.2f g %.2f %.2f %.2f %.2f re f Q\n", rect.gray, rect.x, rect.y, rect.w, rect.h)
		}
	}
	for _, ln := range lines {
		for _, r := range ln.runs {
			if !r.code || r.width <= 0 {
				continue
			}
			// A code block reads as a block: the band spans the text column, not just
			// the characters on this line.
			fmt.Fprintf(&b, "q 0.945 g %.2f %.2f %.2f %.2f re f Q\n", pdfMarginX-2, ln.y-2.6, pdfPageW-2*pdfMarginX+4, ln.size+3.2)
		}
	}
	for _, ln := range lines {
		for _, r := range ln.runs {
			if len(r.gids) == 0 {
				continue
			}
			// Fill colour and line width are graphics-state operators, which a text
			// object may not contain: q/Q around the run keeps the stream legal for
			// every viewer rather than only the tolerant ones.
			b.WriteString("q 0 g ")
			if ln.bold {
				b.WriteString("0.35 w ") // stroke as well as fill: a bold face we do not embed
			}
			fmt.Fprintf(&b, "BT /F1 %.2f Tf 1 0 0 1 %.2f %.2f Tm ", ln.size, r.x, ln.y)
			if ln.bold {
				b.WriteString("2 Tr ")
			}
			b.WriteString("<" + glyphHex(r.gids) + "> Tj ET Q\n")
		}
	}
	fmt.Fprintf(&b, "q 0.75 g 0.5 w %.2f %.2f m %.2f %.2f l S Q\n",
		pdfMarginX, pdfFooterY+9, pdfPageW-pdfMarginX, pdfFooterY+9)
	stamp := fmt.Sprintf("%s   Page %d / %d", title, page, total)
	if gids := sub.encodeText(stamp); len(gids) > 0 {
		fmt.Fprintf(&b, "BT /F1 %.1f Tf 0.45 g 1 0 0 1 %.2f %.2f Tm <%s> Tj ET\n",
			pdfFooterSize, pdfMarginX, pdfFooterY, glyphHex(gids))
	}
	return b.Bytes()
}

// encodeText encodes a string with the subset the page already carries, using
// the same replacement glyph the layout falls back to.
func (sub *pdfSubset) encodeText(s string) []uint16 {
	repl, hasRepl := sub.encode['?']
	out := make([]uint16, 0, len(s))
	for _, r := range s {
		if gid, ok := sub.encode[r]; ok {
			out = append(out, gid)
			continue
		}
		if hasRepl {
			out = append(out, repl)
		}
	}
	return out
}

// glyphHex encodes glyph ids as a PDF hexadecimal string. Identity-H text is two
// bytes per glyph, so no escaping is ever needed and a payload cannot break the
// content stream.
func glyphHex(gids []uint16) string {
	const hex = "0123456789ABCDEF"
	out := make([]byte, 0, 4*len(gids))
	for _, g := range gids {
		out = append(out, hex[g>>12&0xF], hex[g>>8&0xF], hex[g>>4&0xF], hex[g&0xF])
	}
	return string(out)
}

// toUnicodeCMap lets a viewer copy the text back out, mapping every embedded
// glyph to the character it came from.
func toUnicodeCMap(encode map[rune]uint16) []byte {
	type pair struct {
		gid uint16
		r   rune
	}
	pairs := make([]pair, 0, len(encode))
	for r, gid := range encode {
		pairs = append(pairs, pair{gid: gid, r: r})
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].gid < pairs[j].gid })
	var b bytes.Buffer
	b.WriteString("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n")
	b.WriteString("/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n")
	b.WriteString("/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n")
	b.WriteString("1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n")
	for start := 0; start < len(pairs); start += 100 {
		end := min(start+100, len(pairs))
		fmt.Fprintf(&b, "%d beginbfchar\n", end-start)
		for _, p := range pairs[start:end] {
			fmt.Fprintf(&b, "<%04X> <%s>\n", p.gid, utf16Hex(p.r))
		}
		b.WriteString("endbfchar\n")
	}
	b.WriteString("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n")
	return b.Bytes()
}

func utf16Hex(r rune) string {
	const hex = "0123456789ABCDEF"
	units := []uint16{uint16(r)}
	if r > 0xFFFF {
		r -= 0x10000
		units = []uint16{uint16(0xD800 + (r >> 10)), uint16(0xDC00 + (r & 0x3FF))}
	}
	out := make([]byte, 0, 4*len(units))
	for _, u := range units {
		out = append(out, hex[u>>12&0xF], hex[u>>8&0xF], hex[u>>4&0xF], hex[u&0xF])
	}
	return string(out)
}
