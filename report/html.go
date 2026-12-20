package report

import (
	"bytes"
	"fmt"
	stdhtml "html"
	"regexp"
	"strings"

	"unicode"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
	goldmarkhtml "github.com/yuin/goldmark/renderer/html"
)

// HTML renders the same report as Markdown, as one self-contained page.
//
// The Markdown is the single source of truth: this file renders THAT string
// through goldmark and wraps it in the document shell. Building a second,
// hand-written HTML body would eventually disagree with the Markdown — one of
// them would grow a section the other lacks — and two deliverables that
// contradict each other are worse than one.
//
// The page carries no external reference at all (inline CSS, no fonts, no
// scripts), so it opens from a file share, an email attachment or a USB stick
// with the same result, which is what a client deliverable has to do.
func HTML(in Input) string {
	md := Markdown(in)
	return htmlDocument(in, md)
}

// heading is one entry of the table of contents.
type heading struct {
	level int
	id    string
	text  string
}

// htmlDocument wraps the rendered Markdown in the page shell, with a table of
// contents built from the document's own headings.
func htmlDocument(in Input, markdown string) string {
	title := nz(in.Title, "Unnamed task")
	src := []byte(markdown)

	// Parse once, then render that same tree: the anchor ids the contents link
	// to are the ids the renderer emits, so they cannot drift apart.
	doc := markdownRenderer.Parser().Parse(text.NewReader(src))
	headings := collectHeadings(doc, src)
	var buf bytes.Buffer
	if err := markdownRenderer.Renderer().Render(&buf, src, doc); err != nil {
		// A renderer failure must not lose the report: fall back to escaped text
		// inside a <pre>, which is still readable and still complete.
		buf.Reset()
		buf.WriteString("<pre>" + stdhtml.EscapeString(markdown) + "</pre>")
	}
	body := sanitizeReportHTML(buf.String())

	var b strings.Builder
	fmt.Fprintf(&b, "<!doctype html>\n<html lang=\"%s\">\n<head>\n<meta charset=\"utf-8\">\n", documentLang(markdown))
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	fmt.Fprintf(&b, "<title>%s — Penetration Test Report</title>\n", stdhtml.EscapeString(title))
	b.WriteString("<style>\n")
	b.WriteString(reportCSS)
	b.WriteString("</style>\n</head>\n<body>\n")
	b.WriteString("<main class=\"report\">\n")
	b.WriteString(renderContents(headings))
	b.WriteString(body)
	b.WriteString("</main>\n</body>\n</html>\n")
	return b.String()
}

// collectHeadings walks the parsed tree for h2/h3 headings. The document title
// (h1) is excluded: a contents list that starts by linking to itself is noise.
func collectHeadings(doc ast.Node, src []byte) []heading {
	out := []heading{}
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering || n.Kind() != ast.KindHeading {
			return ast.WalkContinue, nil
		}
		h, ok := n.(*ast.Heading)
		if !ok || h.Level < 2 || h.Level > 3 {
			return ast.WalkContinue, nil
		}
		id, _ := h.AttributeString("id")
		idStr, _ := id.([]byte)
		out = append(out, heading{level: h.Level, id: string(idStr), text: string(h.Text(src))})
		return ast.WalkContinue, nil
	})
	return out
}

// renderContents renders the table of contents. Fewer than three entries is not
// a document worth navigating, so nothing is emitted and the report stays as it
// would have been without a contents block.
func renderContents(headings []heading) string {
	if len(headings) < 3 {
		return ""
	}
	var b strings.Builder
	b.WriteString("<nav class=\"contents\">\n<p class=\"contents-title\">Contents</p>\n<ol>\n")
	for _, h := range headings {
		cls := "lvl-2"
		if h.level == 3 {
			cls = "lvl-3"
		}
		fmt.Fprintf(&b, "<li class=\"%s\"><a href=\"#%s\">%s</a></li>\n",
			cls, stdhtml.EscapeString(h.id), stdhtml.EscapeString(h.text))
	}
	b.WriteString("</ol>\n</nav>\n")
	return b.String()
}

// markdownRenderer is the one goldmark configuration every HTML deliverable uses:
// GFM tables/strikethrough and auto heading ids (so the contents can link to
// them).
//
// The report body is written by the agent and quotes target content, so a
// finding can legitimately contain <script>alert(1)</script> or an <img
// onerror=...>: passthrough is kept (dropping it would delete evidence a client
// report has to show), and every rendered fragment goes through
// sanitizeReportHTML first, which removes the active parts and leaves the text.
// Fenced code blocks are escaped by goldmark before this runs, so PoC payloads
// keep their exact bytes inside <pre><code>.
var markdownRenderer = goldmark.New(
	goldmark.WithExtensions(extension.GFM),
	goldmark.WithParserOptions(parser.WithAutoHeadingID()),
	goldmark.WithRendererOptions(goldmarkhtml.WithUnsafe()),
)

var (
	// Whole elements whose content is never safe in a deliverable.
	// RE2 has no backreferences, so the closing tag is spelled as the same
	// alternation rather than \1: an unmatched pair is still removed, and the
	// loose-tag pass below catches whatever is left over.
	sanitizeBlockElements = regexp.MustCompile(`(?is)<\s*(script|style|iframe|object|embed|applet)\b[^>]*>.*?<\s*/\s*(script|style|iframe|object|embed|applet)\s*>`)
	// The same elements left unclosed, plus any stray opening tag.
	sanitizeLooseTags = regexp.MustCompile(`(?is)<\s*/?\s*(script|style|iframe|object|embed|applet|link|meta)\b[^>]*>`)
	// Event handlers: onerror=, onclick=, ... with quoted or bare values.
	sanitizeEventAttrs = regexp.MustCompile(`(?i)\s+on[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	// javascript: / data:text/html URLs in href/src.
	sanitizeScriptURLs = regexp.MustCompile(`(?i)\s+(href|src|xlink:href)\s*=\s*("\s*javascript:[^"]*"|'\s*javascript:[^']*'|javascript:[^\s>]+|"\s*data:text/html[^"]*"|'\s*data:text/html[^']*')`)
)

// sanitizeReportHTML strips the parts of a rendered fragment that would execute
// or navigate on their own. It is applied to everything goldmark produces,
// including quoted target content, and never to the page shell.
func sanitizeReportHTML(s string) string {
	s = sanitizeBlockElements.ReplaceAllString(s, "")
	s = sanitizeLooseTags.ReplaceAllString(s, "")
	s = sanitizeEventAttrs.ReplaceAllString(s, "")
	s = sanitizeScriptURLs.ReplaceAllString(s, "")
	return s
}

// documentLang picks the page language from the report's own text instead of
// hardcoding English: a Chinese report must not be labelled en, or the browser
// picks the wrong font stack and screen readers switch voice.
func documentLang(text string) string {
	hans, total := 0, 0
	for _, r := range text {
		if unicode.IsSpace(r) {
			continue
		}
		total++
		if unicode.Is(unicode.Han, r) {
			hans++
		}
	}
	if total > 0 && hans*2 >= total {
		return "zh-CN"
	}
	return "en"
}

// renderMarkdownHTML converts the report Markdown to an HTML fragment.
func renderMarkdownHTML(markdown string) string {
	var buf bytes.Buffer
	if err := markdownRenderer.Convert([]byte(markdown), &buf); err != nil {
		// A renderer failure must not lose the report: fall back to escaped text
		// inside a <pre>, which is still readable and still complete.
		return "<pre>" + stdhtml.EscapeString(markdown) + "</pre>"
	}
	return sanitizeReportHTML(buf.String())
}

// reportCSS is inline on purpose (see HTML). It is deliberately plain: a report
// is read on paper and on screen, so it uses a system font stack, one accent
// colour, and print rules that keep headings with their content.
const reportCSS = `
:root { color-scheme: light; }
* { box-sizing: border-box; }
body {
  margin: 0; padding: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, "Noto Sans", sans-serif;
  font-size: 15px; line-height: 1.65; color: #1f2328; background: #fff;
}
main.report { max-width: 60rem; margin: 0 auto; padding: 3rem 1.5rem 6rem; }
h1 { font-size: 1.9rem; line-height: 1.25; margin: 0 0 1.25rem; padding-bottom: .75rem; border-bottom: 1px solid #d8dee4; }
h2 { font-size: 1.35rem; margin: 2.5rem 0 .75rem; padding-bottom: .4rem; border-bottom: 1px solid #eaeef2; }
h3 { font-size: 1.1rem; margin: 2rem 0 .5rem; }
h4 { font-size: 1rem; margin: 1.5rem 0 .5rem; }
p, ul, ol, blockquote, table, pre { margin: 0 0 1rem; }
ul, ol { padding-left: 1.5rem; }
li + li { margin-top: .25rem; }
a { color: #0969da; }
code { font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace; font-size: .88em; }
:not(pre) > code { background: #f6f8fa; border: 1px solid #eaeef2; border-radius: 4px; padding: .1em .35em; }
pre { background: #f6f8fa; border: 1px solid #eaeef2; border-radius: 6px; padding: .85rem 1rem; overflow-x: auto; }
pre code { font-size: .85em; line-height: 1.5; }
blockquote { border-left: 3px solid #d0d7de; color: #57606a; padding: 0 0 0 1rem; }
table { border-collapse: collapse; width: 100%; font-size: .92em; }
th, td { border: 1px solid #d8dee4; padding: .45rem .7rem; text-align: left; vertical-align: top; }
th { background: #f6f8fa; font-weight: 600; }
hr { border: 0; border-top: 1px solid #d8dee4; margin: 2rem 0; }
img { max-width: 100%; height: auto; }
nav.contents { margin: 0 0 2.5rem; padding: 1rem 1.25rem; background: #f6f8fa; border: 1px solid #eaeef2; border-radius: 6px; }
nav.contents .contents-title { margin: 0 0 .5rem; font-size: .78rem; font-weight: 600; letter-spacing: .06em; text-transform: uppercase; color: #57606a; }
nav.contents ol { list-style: none; margin: 0; padding: 0; }
nav.contents li { margin: .15rem 0; font-size: .92em; }
nav.contents li.lvl-3 { padding-left: 1.25rem; font-size: .88em; }
nav.contents a { text-decoration: none; }
nav.contents a:hover { text-decoration: underline; }
@media print {
  main.report { max-width: none; padding: 0; }
  h1, h2, h3 { break-after: avoid-page; }
  pre, table, blockquote { break-inside: avoid; }
  a { color: inherit; text-decoration: none; }
  nav.contents { break-inside: avoid; }
}
`
