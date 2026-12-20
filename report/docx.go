package report

import (
	"archive/zip"
	"bytes"
	"fmt"
	"strings"
)

// Docx renders the same report as a Word document.
//
// The report has exactly one source of truth (Markdown), and every other format is
// derived from it, so the deliverables cannot disagree. Word is not an exception:
// MarkdownDocx walks the small subset Markdown actually emits — headings, bullets,
// fenced blocks, bold, inline code — and writes WordprocessingML for it. No part of
// the report is dropped to fit the format.
func Docx(in Input) ([]byte, error) { return MarkdownDocx(Markdown(in)) }

// MarkdownDocx converts the report Markdown subset to a .docx package.
func MarkdownDocx(md string) ([]byte, error) {
	body := markdownBody(md)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	parts := []struct {
		name string
		body string
	}{
		{"[Content_Types].xml", contentTypes},
		{"_rels/.rels", rootRels},
		{"word/document.xml", documentXML(body)},
		{"word/styles.xml", stylesXML},
		{"word/_rels/document.xml.rels", documentRels},
	}
	for _, p := range parts {
		w, err := zw.Create(p.name)
		if err != nil {
			return nil, fmt.Errorf("report: docx part %s: %w", p.name, err)
		}
		if _, err := w.Write([]byte(p.body)); err != nil {
			return nil, fmt.Errorf("report: docx write %s: %w", p.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("report: docx close: %w", err)
	}
	return buf.Bytes(), nil
}

// para is one rendered block: a style name and its inline text.
type para struct {
	style  string // "" = body, Heading1..3, Code, Bullet
	text   string
	noMark bool // a heading-shaped line that is decoration, not a section
}

// markdownBody flattens the report Markdown into paragraphs. Bullets keep their
// text without the leading dash (the style adds the bullet), and a fenced block
// keeps one paragraph per source line so a PoC stays readable.
func markdownBody(md string) []para {
	var out []para
	var paraBuf []string
	flush := func() {
		if len(paraBuf) == 0 {
			return
		}
		text := strings.TrimSpace(strings.Join(paraBuf, " "))
		paraBuf = nil
		if text == "" {
			return
		}
		out = append(out, para{text: text})
	}
	inFence := false
	for _, raw := range strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n") {
		line := strings.TrimRight(raw, " \t")
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			if inFence {
				inFence = false
			} else {
				flush()
				inFence = true
			}
			continue
		}
		if inFence {
			out = append(out, para{style: "Code", text: line})
			continue
		}
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "":
			flush()
		case strings.HasPrefix(trimmed, "### "):
			flush()
			out = append(out, para{style: "Heading3", text: strings.TrimSpace(trimmed[4:])})
		case strings.HasPrefix(trimmed, "## "):
			flush()
			out = append(out, para{style: "Heading2", text: strings.TrimSpace(trimmed[3:])})
		case strings.HasPrefix(trimmed, "# "):
			flush()
			out = append(out, para{style: "Heading1", text: strings.TrimSpace(trimmed[2:])})
		case strings.HasPrefix(trimmed, "- "):
			flush()
			out = append(out, para{style: "Bullet", text: strings.TrimSpace(trimmed[2:])})
		default:
			// Soft-wrap continuation: flush() joins the accumulated lines with a
			// single space, the way Markdown renders one paragraph.
			paraBuf = append(paraBuf, trimmed)
		}
	}
	flush()
	return out
}

func documentXML(paras []para) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n")
	b.WriteString(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>`)
	for _, p := range paras {
		b.WriteString(paragraphXML(p))
	}
	// A4 portrait with 2cm margins, the shape the HTML export uses.
	b.WriteString(`<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="709" w:footer="709" w:gutter="0"/></w:sectPr>`)
	b.WriteString(`</w:body></w:document>`)
	return b.String()
}

func paragraphXML(p para) string {
	var b strings.Builder
	b.WriteString("<w:p>")
	if p.style != "" {
		b.WriteString(`<w:pPr><w:pStyle w:val="` + p.style + `"/></w:pPr>`)
	}
	for _, run := range inlineRuns(p.text) {
		b.WriteString("<w:r><w:rPr>")
		if run.bold {
			b.WriteString("<w:b/><w:bCs/>")
		}
		if run.code {
			b.WriteString(`<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/>`)
		}
		b.WriteString("</w:rPr><w:t xml:space=\"preserve\">")
		b.WriteString(xmlEscape(run.text))
		b.WriteString("</w:t></w:r>")
	}
	b.WriteString("</w:p>")
	return b.String()
}

type run struct {
	text string
	bold bool
	code bool
}

// inlineRuns splits **bold** and `code` spans into runs. Unterminated markers are
// kept as literal text: a half-written report must still open.
func inlineRuns(s string) []run {
	var out []run
	var plain strings.Builder
	flushPlain := func() {
		if plain.Len() > 0 {
			out = append(out, run{text: plain.String()})
			plain.Reset()
		}
	}
	for i := 0; i < len(s); {
		switch {
		case strings.HasPrefix(s[i:], "**"):
			end := strings.Index(s[i+2:], "**")
			if end < 0 {
				plain.WriteString(s[i:])
				i = len(s)
				continue
			}
			flushPlain()
			out = append(out, run{text: s[i+2 : i+2+end], bold: true})
			i += 2 + end + 2
		case s[i] == '`':
			end := strings.IndexByte(s[i+1:], '`')
			if end < 0 {
				plain.WriteByte(s[i])
				i++
				continue
			}
			flushPlain()
			out = append(out, run{text: s[i+1 : i+1+end], code: true})
			i += 1 + end + 1
		default:
			plain.WriteByte(s[i])
			i++
		}
	}
	flushPlain()
	if len(out) == 0 {
		out = append(out, run{text: " "})
	}
	return out
}

func xmlEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&apos;")
		default:
			if r == '\t' || r == '\n' || r >= 0x20 {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

const contentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>`

const rootRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`

const documentRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`

// stylesXML defines the styles the body references. Word falls back to defaults for
// an unknown style, so this list only needs to cover what markdownBody emits.
const stylesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="Microsoft YaHei"/><w:sz w:val="21"/><w:szCs w:val="21"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="276" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:qFormat/><w:pPr><w:outlineLvl w:val="0"/><w:spacing w:before="240" w:after="120"/></w:pPr><w:rPr><w:b/><w:sz w:val="40"/><w:szCs w:val="40"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:qFormat/><w:pPr><w:outlineLvl w:val="1"/><w:spacing w:before="240" w:after="120"/></w:pPr><w:rPr><w:b/><w:sz w:val="30"/><w:szCs w:val="30"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:qFormat/><w:pPr><w:outlineLvl w:val="2"/><w:spacing w:before="200" w:after="80"/></w:pPr><w:rPr><w:b/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Bullet"><w:name w:val="List Bullet"/><w:basedOn w:val="Normal"/><w:pPr><w:ind w:left="420" w:hanging="240"/><w:spacing w:after="60"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="Code"><w:name w:val="Code"/><w:basedOn w:val="Normal"/><w:pPr><w:shd w:val="clear" w:color="auto" w:fill="F4F4F4"/><w:spacing w:after="0" w:line="240" w:lineRule="auto"/><w:ind w:left="240"/></w:pPr><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/><w:sz w:val="18"/></w:rPr></w:style>
</w:styles>`
