package report

// Writes the report as a PDF without a PDF library: the format is small enough to
// emit directly, and the alternative (a headless browser) would make the export
// depend on a sidecar that an installation may not run.
//
// The hard part is not the file structure but the text: a report written in
// Chinese has to survive the trip, and the PDF base-14 fonts only cover Latin-1.
// So the export embeds a Unicode TrueType font, subsetted to the glyphs the
// report actually uses — a full CJK face is 8-20 MB and a whole-face embed would
// make every deliverable that size. Glyph ids stay as they are in the source
// font (unused ones get an empty outline), so CIDToGIDMap stays /Identity and
// the character map needs no rewriting.
//
// This file holds the font engine: parse an sfnt (bare TrueType or one face of a
// .ttc collection), read its metrics and cmap, and re-emit a subsetted font.

import (
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
)

var errShortFont = fmt.Errorf("report: font table is truncated")

// sfnt is a parsed font file: the raw bytes plus the table directory. Table
// slices point into data, so parsing a 20 MB collection costs no copy.
type sfnt struct {
	data   []byte
	tables map[string][]byte
}

// parseSFNT reads the offset table of a bare TrueType font, or the first face of
// a TrueType Collection. CFF outlines (OTTO) are refused: this writer needs glyf.
func parseSFNT(data []byte) (sf *sfnt, err error) {
	defer func() {
		// A malformed font must not take the panel down; every offset below is
		// checked against the file, but a bounds check is easier to get right
		// once, here, than at each of the two dozen reads.
		if r := recover(); r != nil {
			sf, err = nil, fmt.Errorf("report: unreadable font: %v", r)
		}
	}()
	base := 0
	if len(data) >= 12 && string(data[0:4]) == "ttcf" {
		if n := int(be32(data[8:])); n < 1 {
			return nil, fmt.Errorf("report: empty font collection")
		}
		base = int(be32(data[12:]))
	}
	if base+12 > len(data) {
		return nil, errShortFont
	}
	switch string(data[base : base+4]) {
	case "\x00\x01\x00\x00", "true", "ttcf":
	case "OTTO":
		return nil, fmt.Errorf("report: font has CFF outlines, which this writer cannot embed")
	default:
		return nil, fmt.Errorf("report: not a TrueType font")
	}
	numTables := int(be16(data[base+4:]))
	if base+12+16*numTables > len(data) {
		return nil, errShortFont
	}
	sf = &sfnt{data: data, tables: make(map[string][]byte, numTables)}
	for i := 0; i < numTables; i++ {
		rec := data[base+12+16*i:]
		tag := string(rec[0:4])
		off := int(be32(rec[8:]))
		length := int(be32(rec[12:]))
		if off < 0 || length < 0 || off+length > len(data) {
			return nil, errShortFont
		}
		sf.tables[tag] = data[off : off+length]
	}
	for _, tag := range []string{"head", "hhea", "maxp", "hmtx", "cmap", "glyf", "loca"} {
		if len(sf.tables[tag]) == 0 {
			return nil, fmt.Errorf("report: font has no %s table", tag)
		}
	}
	return sf, nil
}

// pdfFace is the metrics half of a font: everything the layout needs, and
// nothing about outlines.
type pdfFace struct {
	psName     string
	unitsPerEm int
	ascent     int // font units, positive
	descent    int // font units, negative
	capHeight  int
	bbox       [4]int
	numGlyphs  int
	indexToLoc int // 0 = short loca, 1 = long
	cmap       map[rune]uint16
	advance    []uint16 // per glyph id, font units
	glyfOff    []int    // per glyph id + 1, byte offsets into glyf
	sf         *sfnt
	path       string
}

// loadPDFFace parses one font file and caches it: an export walks the whole
// glyph directory, and reading a 20 MB collection once per download is wasteful
// when every report in a session uses the same face.
var (
	pdfFaceMu    sync.Mutex
	pdfFaceCache = map[string]*pdfFace{}
)

func loadPDFFace(path string) (*pdfFace, error) {
	pdfFaceMu.Lock()
	if f, ok := pdfFaceCache[path]; ok {
		pdfFaceMu.Unlock()
		return f, nil
	}
	pdfFaceMu.Unlock()

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	f, err := parsePDFFace(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	f.path = path
	pdfFaceMu.Lock()
	pdfFaceCache[path] = f
	pdfFaceMu.Unlock()
	return f, nil
}

// parsePDFFace reads the metrics, the character map and the glyph directory.
func parsePDFFace(data []byte) (*pdfFace, error) {
	sf, err := parseSFNT(data)
	if err != nil {
		return nil, err
	}
	head := sf.tables["head"]
	hhea := sf.tables["hhea"]
	maxp := sf.tables["maxp"]
	if len(head) < 54 || len(hhea) < 36 || len(maxp) < 6 {
		return nil, errShortFont
	}
	f := &pdfFace{sf: sf}
	f.unitsPerEm = int(be16(head[18:]))
	if f.unitsPerEm <= 0 {
		return nil, fmt.Errorf("report: font declares no em size")
	}
	f.indexToLoc = int(int16(be16(head[50:])))
	f.bbox = [4]int{
		int(int16(be16(head[36:]))), int(int16(be16(head[38:]))),
		int(int16(be16(head[40:]))), int(int16(be16(head[42:]))),
	}
	f.ascent = int(int16(be16(hhea[4:])))
	f.descent = int(int16(be16(hhea[6:])))
	if f.ascent <= 0 || f.descent >= 0 {
		// Some fonts carry an empty hhea ascent; fall back to the bounding box so
		// the PDF still declares a sane font descriptor.
		f.ascent = max(f.ascent, f.bbox[3])
		f.descent = min(f.descent, f.bbox[1])
	}
	f.numGlyphs = int(be16(maxp[4:]))
	if f.numGlyphs <= 0 {
		return nil, fmt.Errorf("report: font declares no glyphs")
	}
	f.cmap = parseCMAP(sf.tables["cmap"])
	f.parseAdvances()
	if err := f.parseGlyphOffsets(); err != nil {
		return nil, err
	}
	f.psName = fontPostScriptName(sf, "ArtexReport")
	f.capHeight = f.ascent
	if os2 := sf.tables["OS/2"]; len(os2) >= 90 && be16(os2[0:]) >= 2 {
		if c := int(int16(be16(os2[88:]))); c > 0 {
			f.capHeight = c
		}
	}
	return f, nil
}

func (f *pdfFace) parseAdvances() {
	hhea := f.sf.tables["hhea"]
	hmtx := f.sf.tables["hmtx"]
	numH := int(be16(hhea[34:]))
	if numH < 1 || numH > f.numGlyphs {
		numH = 1
	}
	f.advance = make([]uint16, f.numGlyphs)
	for gid := 0; gid < f.numGlyphs; gid++ {
		at := 4 * min(gid, numH-1)
		if at+2 > len(hmtx) {
			f.advance[gid] = uint16(f.unitsPerEm / 2)
			continue
		}
		f.advance[gid] = be16(hmtx[at:])
	}
}

func (f *pdfFace) parseGlyphOffsets() error {
	loca := f.sf.tables["loca"]
	glyf := f.sf.tables["glyf"]
	f.glyfOff = make([]int, f.numGlyphs+1)
	for i := 0; i <= f.numGlyphs; i++ {
		var off int
		if f.indexToLoc == 0 {
			if 2*i+2 > len(loca) {
				return errShortFont
			}
			off = 2 * int(be16(loca[2*i:]))
		} else {
			if 4*i+4 > len(loca) {
				return errShortFont
			}
			off = int(be32(loca[4*i:]))
		}
		if off < 0 || off > len(glyf) {
			return errShortFont
		}
		f.glyfOff[i] = off
	}
	return nil
}

// glyph returns one glyph's outline bytes, empty for a blank glyph.
func (f *pdfFace) glyph(gid int) []byte {
	if gid < 0 || gid >= f.numGlyphs {
		return nil
	}
	start, end := f.glyfOff[gid], f.glyfOff[gid+1]
	if end <= start {
		return nil
	}
	return f.sf.tables["glyf"][start:end]
}

// parseCMAP reads the best Unicode subtable. Preference follows what a PDF
// viewer needs to copy text back out: full Unicode first, then the BMP.
func parseCMAP(cmap []byte) map[rune]uint16 {
	out := map[rune]uint16{}
	if len(cmap) < 4 {
		return out
	}
	n := int(be16(cmap[2:]))
	best, bestRank := -1, 0
	for i := 0; i < n; i++ {
		rec := cmap[4+8*i:]
		if len(rec) < 8 {
			break
		}
		platform, encoding := int(be16(rec[0:])), int(be16(rec[2:]))
		rank := 0
		switch {
		case platform == 3 && encoding == 10, platform == 0 && encoding >= 4:
			rank = 3 // full Unicode (format 12)
		case platform == 3 && encoding == 1, platform == 0:
			rank = 2 // BMP (format 4)
		}
		if rank > bestRank {
			best, bestRank = int(be32(rec[4:])), rank
		}
	}
	if best < 0 || best+4 > len(cmap) {
		return out
	}
	sub := cmap[best:]
	switch be16(sub[0:]) {
	case 4:
		parseCMAP4(sub, out)
	case 12:
		parseCMAP12(sub, out)
	}
	return out
}

func parseCMAP4(t []byte, out map[rune]uint16) {
	if len(t) < 16 {
		return
	}
	segX2 := int(be16(t[6:]))
	seg := segX2 / 2
	endBase := 14
	startBase := endBase + segX2 + 2
	deltaBase := startBase + segX2
	rangeBase := deltaBase + segX2
	if rangeBase+segX2 > len(t) {
		return
	}
	for i := 0; i < seg; i++ {
		end := int(be16(t[endBase+2*i:]))
		start := int(be16(t[startBase+2*i:]))
		delta := int(int16(be16(t[deltaBase+2*i:])))
		rangeOff := int(be16(t[rangeBase+2*i:]))
		if start > end || start == 0xFFFF {
			continue
		}
		for c := start; c <= end; c++ {
			if _, dup := out[rune(c)]; dup {
				continue
			}
			if rangeOff == 0 {
				out[rune(c)] = uint16((c + delta) & 0xFFFF)
				continue
			}
			at := rangeBase + 2*i + rangeOff + 2*(c-start)
			if at+2 > len(t) {
				continue
			}
			gid := int(be16(t[at:]))
			if gid != 0 {
				out[rune(c)] = uint16((gid + delta) & 0xFFFF)
			}
		}
	}
}

func parseCMAP12(t []byte, out map[rune]uint16) {
	if len(t) < 16 {
		return
	}
	groups := int(be32(t[12:]))
	for i := 0; i < groups; i++ {
		at := 16 + 12*i
		if at+12 > len(t) {
			return
		}
		start, end := be32(t[at:]), be32(t[at+4:])
		gid := be32(t[at+8:])
		if end < start || end-start > 0x10FFFF {
			continue
		}
		for c := start; c <= end; c++ {
			r := rune(c)
			if _, dup := out[r]; dup {
				continue
			}
			out[r] = uint16(gid + (c - start))
		}
	}
}

// fontPostScriptName reads name id 6 and reduces it to the ASCII a PDF name may
// hold. The fallback keeps every export self-consistent when a font ships no
// usable name record.
func fontPostScriptName(sf *sfnt, fallback string) string {
	name := sf.tables["name"]
	if len(name) < 6 {
		return fallback
	}
	count, strOff := int(be16(name[2:])), int(be16(name[4:]))
	for i := 0; i < count; i++ {
		rec := name[6+12*i:]
		if len(rec) < 12 {
			break
		}
		if int(be16(rec[6:])) != 6 {
			continue
		}
		length, off := int(be16(rec[8:])), int(be16(rec[10:]))
		if strOff+off+length > len(name) {
			continue
		}
		raw := name[strOff+off : strOff+off+length]
		// Platform 3 names are UTF-16BE; platform 1 names are single-byte.
		var b strings.Builder
		if be16(rec[0:]) == 3 {
			for j := 0; j+1 < len(raw); j += 2 {
				if c := be16(raw[j:]); c < 0x80 {
					b.WriteByte(byte(c))
				}
			}
		} else {
			for _, c := range raw {
				if c < 0x80 {
					b.WriteByte(c)
				}
			}
		}
		if s := sanitizePDFName(b.String()); s != "" {
			return s
		}
	}
	return fallback
}

// sanitizePDFName keeps the characters a PDF name may carry unescaped. Anything
// else would need hex escaping in FontName, FontDescriptor and BaseFont at once.
func sanitizePDFName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r > ' ' && r < 0x7F && !strings.ContainsRune("()<>[]{}/%#", r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Subsetting
// ---------------------------------------------------------------------------

// pdfSubset is an embedded font: the subsetted TrueType file, the rune → glyph
// map the writer encodes text with, and the advance widths of the glyphs kept.
type pdfSubset struct {
	face   *pdfFace
	file   []byte
	encode map[rune]uint16
	widths map[uint16]uint16 // advance widths, in the source font's units
}

// subsetFace keeps the glyphs the given runes need — plus every component of a
// composite glyph, or the letter would vanish and leave a blank box — and
// rebuilds glyf, loca and head around them.
func subsetFace(f *pdfFace, runes []rune) *pdfSubset {
	enc := make(map[rune]uint16, len(runes))
	keep := map[int]bool{0: true}
	widths := map[uint16]uint16{}
	for _, r := range runes {
		gid, ok := f.cmap[r]
		if !ok {
			continue
		}
		enc[r] = gid
		keep[int(gid)] = true
	}
	// Components of composite glyphs, transitively: a composite references
	// other glyph ids by index, and a subset without them is a blank outline.
	for changed := true; changed; {
		changed = false
		for gid := range keep {
			for _, comp := range f.components(gid) {
				if !keep[comp] {
					keep[comp] = true
					changed = true
				}
			}
		}
	}
	for gid := range keep {
		widths[uint16(gid)] = f.advance[gid]
	}
	return &pdfSubset{face: f, file: f.buildSubset(keep), encode: enc, widths: widths}
}

// components lists the glyph ids a composite glyph refers to; a simple glyph has
// none.
func (f *pdfFace) components(gid int) []int {
	g := f.glyph(gid)
	if len(g) < 10 || int(int16(be16(g[0:]))) >= 0 {
		return nil
	}
	var out []int
	at := 10
	for {
		if at+4 > len(g) {
			break
		}
		flags := int(be16(g[at:]))
		comp := int(be16(g[at+2:]))
		at += 4
		out = append(out, comp)
		if flags&0x0001 != 0 { // ARG_1_AND_2_ARE_WORDS
			at += 4
		} else {
			at += 2
		}
		switch {
		case flags&0x0008 != 0: // WE_HAVE_A_SCALE
			at += 2
		case flags&0x0040 != 0: // WE_HAVE_AN_X_AND_Y_SCALE
			at += 4
		case flags&0x0080 != 0: // WE_HAVE_A_TWO_BY_TWO
			at += 8
		}
		if flags&0x0020 == 0 { // MORE_COMPONENTS
			break
		}
	}
	return out
}

// buildSubset re-emits the font with only the kept glyphs' outlines. Glyph ids
// are unchanged (dropped glyphs get a zero-length outline), which is what lets
// the PDF use CIDToGIDMap /Identity.
func (f *pdfFace) buildSubset(keep map[int]bool) []byte {
	glyf := make([]byte, 0, 64*len(keep))
	loca := make([]byte, 4*(f.numGlyphs+1))
	for gid := 0; gid < f.numGlyphs; gid++ {
		binary.BigEndian.PutUint32(loca[4*gid:], uint32(len(glyf)))
		if !keep[gid] {
			continue
		}
		g := f.glyph(gid)
		glyf = append(glyf, g...)
		for len(glyf)%4 != 0 {
			glyf = append(glyf, 0)
		}
	}
	binary.BigEndian.PutUint32(loca[4*f.numGlyphs:], uint32(len(glyf)))

	head := append([]byte(nil), f.sf.tables["head"]...)
	binary.BigEndian.PutUint16(head[50:], 1) // long loca offsets
	binary.BigEndian.PutUint32(head[8:], 0)  // checksum adjustment, set at assembly

	tables := make([]namedTable, 0, len(f.sf.tables))
	for tag, data := range f.sf.tables {
		switch tag {
		case "glyf", "loca", "head", "DSIG":
			// DSIG signs the original table set; keeping it would be a lie.
			continue
		}
		tables = append(tables, namedTable{tag: tag, data: data})
	}
	tables = append(tables,
		namedTable{tag: "head", data: head},
		namedTable{tag: "glyf", data: glyf},
		namedTable{tag: "loca", data: loca},
	)
	return assembleSFNT(tables)
}

// assembleSFNT writes a standalone TrueType file from a table set.
func assembleSFNT(tables []namedTable) []byte {
	sort.Slice(tables, func(i, j int) bool { return tables[i].tag < tables[j].tag })
	n := len(tables)
	pow2 := 1
	for pow2*2 <= n {
		pow2 *= 2
	}
	buf := make([]byte, 12+16*n)
	copy(buf[0:], []byte{0x00, 0x01, 0x00, 0x00})
	binary.BigEndian.PutUint16(buf[4:], uint16(n))
	binary.BigEndian.PutUint16(buf[6:], uint16(pow2*16))
	binary.BigEndian.PutUint16(buf[8:], uint16(log2i(pow2)))
	binary.BigEndian.PutUint16(buf[10:], uint16(n*16-pow2*16))
	headAt := -1
	for i, t := range tables {
		for len(buf)%4 != 0 {
			buf = append(buf, 0)
		}
		off := len(buf)
		buf = append(buf, t.data...)
		for len(buf)%4 != 0 {
			buf = append(buf, 0)
		}
		rec := buf[12+16*i:]
		copy(rec[0:], t.tag)
		binary.BigEndian.PutUint32(rec[4:], tableChecksum(t.data))
		binary.BigEndian.PutUint32(rec[8:], uint32(off))
		binary.BigEndian.PutUint32(rec[12:], uint32(len(t.data)))
		if t.tag == "head" {
			headAt = off
		}
	}
	if headAt >= 0 {
		// The adjustment is defined so the whole file sums to 0xB1B0AFBA.
		binary.BigEndian.PutUint32(buf[headAt+8:], 0)
		binary.BigEndian.PutUint32(buf[headAt+8:], 0xB1B0AFBA-tableChecksum(buf))
	}
	return buf
}

func tableChecksum(b []byte) uint32 {
	var sum uint32
	for i := 0; i < len(b); i += 4 {
		var v uint32
		for j := 0; j < 4; j++ {
			v <<= 8
			if i+j < len(b) {
				v |= uint32(b[i+j])
			}
		}
		sum += v
	}
	return sum
}

func log2i(n int) int {
	l := 0
	for n > 1 {
		n >>= 1
		l++
	}
	return l
}

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }

type namedTable struct {
	tag  string
	data []byte
}
