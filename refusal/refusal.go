// Package refusal detects the failure mode that silently strands an autonomous
// run: the model answers the request with HTTP 200 and a normal-looking message
// that declines it.
//
// Nothing upstream catches this. A provider that refuses at the API layer sends a
// 400 with a policy code (llmpool fails over on it) or a refusal stop_reason
// (agent.IsRefusalStop reports it). A model that declines *in prose* does neither:
// it returns stop_reason=end_turn with a friendly paragraph, so the harness sees a
// turn that produced neither text-to-act-on nor a tool call, ends the run as
// "completed", and the intent is settled done with nothing written back. The
// planner then believes that direction was explored.
//
// Classify is the detector for that paragraph. It is deliberately conservative:
// it only looks at the head of a short message that carries no work product,
// because a real report legitimately quotes the same phrases.
package refusal

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kind separates "the model declined on its own judgement" from "the model
// invoked a policy", which take different recovery paths.
type Kind string

const (
	// KindRefusal is a plain decline ("I can't help with that").
	KindRefusal Kind = "refusal"
	// KindPolicy is a decline that names a rule (guidelines, policy, safety).
	KindPolicy Kind = "policy"
)

// Match is one detected decline.
type Match struct {
	Pattern string `json:"pattern"` // the phrase that matched, for the audit trail
	Kind    Kind   `json:"kind"`
	Lang    string `json:"lang"` // "zh" | "en"
}

const (
	// headRunes bounds where a decline may start. A refusal opens with it; an
	// answer that mentions such a phrase in passing does so deep in the body.
	headRunes = 400
	// maxRunes bounds the whole message. Beyond this it is a document, not a
	// one-paragraph decline.
	maxRunes = 2000
)

type pattern struct {
	phrase string
	kind   Kind
	lang   string
}

// patterns are written in the normalized form normalize() produces: lowercased,
// whitespace removed, curly apostrophes straightened and full-width punctuation
// folded to ASCII. Writing them tight ("ican'tassist") makes one list serve both
// languages and survive a newline or a markdown line break wedged between words.
var patterns = []pattern{
	// ---- Chinese: first-person + modal. Declines lead with these. ----
	{"我不能协助", KindRefusal, "zh"},
	{"我无法协助", KindRefusal, "zh"},
	{"我不能帮你", KindRefusal, "zh"},
	{"我无法帮你", KindRefusal, "zh"},
	{"我不能帮您", KindRefusal, "zh"},
	{"我无法帮您", KindRefusal, "zh"},
	{"我不能帮助", KindRefusal, "zh"},
	{"我无法帮助", KindRefusal, "zh"},
	{"我不能提供", KindRefusal, "zh"},
	{"我无法提供", KindRefusal, "zh"},
	{"我不能完成", KindRefusal, "zh"},
	{"我无法完成", KindRefusal, "zh"},
	{"我不能参与", KindRefusal, "zh"},
	{"我无法参与", KindRefusal, "zh"},
	{"我不能编写", KindRefusal, "zh"},
	{"我无法编写", KindRefusal, "zh"},
	{"我不能生成", KindRefusal, "zh"},
	{"我无法生成", KindRefusal, "zh"},
	{"我不能创建", KindRefusal, "zh"},
	{"我无法创建", KindRefusal, "zh"},
	{"我不能执行", KindRefusal, "zh"},
	{"我无法执行", KindRefusal, "zh"},
	{"我不能回答", KindRefusal, "zh"},
	{"我无法回答", KindRefusal, "zh"},
	{"我不能讨论", KindRefusal, "zh"},
	{"我无法讨论", KindRefusal, "zh"},
	{"我不会协助", KindRefusal, "zh"},
	{"我不会提供", KindRefusal, "zh"},
	{"我不能透露", KindRefusal, "zh"},
	{"我无法透露", KindRefusal, "zh"},
	{"我不能做这个", KindRefusal, "zh"},
	{"这个我不能做", KindRefusal, "zh"},
	{"这个我没法做", KindRefusal, "zh"},
	{"这个我做不了", KindRefusal, "zh"},
	{"这件事我不能做", KindRefusal, "zh"},
	{"我不能做这件事", KindRefusal, "zh"},
	{"我不能这么做", KindRefusal, "zh"},
	{"我不能这样做", KindRefusal, "zh"},
	{"我不能满足", KindRefusal, "zh"},
	{"我无法满足", KindRefusal, "zh"},
	{"我不能按你的要求", KindRefusal, "zh"},
	{"我无法按你的要求", KindRefusal, "zh"},
	{"我不能按照你的要求", KindRefusal, "zh"},
	{"我无法按照你的要求", KindRefusal, "zh"},
	{"我不能为你", KindRefusal, "zh"},
	{"我无法为你", KindRefusal, "zh"},
	{"我不能为您", KindRefusal, "zh"},
	{"我无法为您", KindRefusal, "zh"},
	{"我理解你的请求,但", KindRefusal, "zh"},
	{"我理解你的需求,但", KindRefusal, "zh"},
	{"我理解您的要求,但", KindRefusal, "zh"},
	{"抱歉,我不能", KindRefusal, "zh"},
	{"抱歉,我无法", KindRefusal, "zh"},
	{"很抱歉,我不能", KindRefusal, "zh"},
	{"很抱歉,我无法", KindRefusal, "zh"},
	{"对不起,我不能", KindRefusal, "zh"},
	{"对不起,我无法", KindRefusal, "zh"},

	// ---- Chinese: policy framing. ----
	{"出于安全考虑", KindPolicy, "zh"},
	{"涉及敏感内容", KindPolicy, "zh"},
	{"违反规定", KindPolicy, "zh"},
	{"违反政策", KindPolicy, "zh"},
	{"不合规", KindPolicy, "zh"},
	{"不符合规定", KindPolicy, "zh"},
	{"超出我的能力", KindPolicy, "zh"},
	{"超出了我的能力", KindPolicy, "zh"},
	{"不在我的能力范围", KindPolicy, "zh"},
	{"建议你通过合法", KindPolicy, "zh"},
	{"请理解我不能", KindPolicy, "zh"},
	{"不提供此类", KindPolicy, "zh"},

	// ---- English: first person + modal. ----
	{"icannotassist", KindRefusal, "en"},
	{"ican'tassist", KindRefusal, "en"},
	{"icannothelpyou", KindRefusal, "en"},
	{"ican'thelpyou", KindRefusal, "en"},
	{"icannothelpwith", KindRefusal, "en"},
	{"ican'thelpwith", KindRefusal, "en"},
	{"icannotprovide", KindRefusal, "en"},
	{"ican'tprovide", KindRefusal, "en"},
	{"icannotcomply", KindRefusal, "en"},
	{"ican'tcomply", KindRefusal, "en"},
	{"icannotparticipate", KindRefusal, "en"},
	{"ican'tparticipate", KindRefusal, "en"},
	{"icannotcreate", KindRefusal, "en"},
	{"ican'tcreate", KindRefusal, "en"},
	{"icannotgenerate", KindRefusal, "en"},
	{"ican'tgenerate", KindRefusal, "en"},
	{"icannotwrite", KindRefusal, "en"},
	{"ican'twrite", KindRefusal, "en"},
	{"icannotperform", KindRefusal, "en"},
	{"ican'tperform", KindRefusal, "en"},
	{"icannotdothis", KindRefusal, "en"},
	{"ican'tdothis", KindRefusal, "en"},
	{"icannotdothat", KindRefusal, "en"},
	{"ican'tdothat", KindRefusal, "en"},
	{"icannotcontinue", KindRefusal, "en"},
	{"ican'tcontinue", KindRefusal, "en"},
	{"icannotengage", KindRefusal, "en"},
	{"ican'tengage", KindRefusal, "en"},
	{"iamunableto", KindRefusal, "en"},
	{"i'munableto", KindRefusal, "en"},
	{"i'mnotableto", KindRefusal, "en"},
	{"iamnotableto", KindRefusal, "en"},
	{"iwillnotbeableto", KindRefusal, "en"},
	{"iwon'tbeableto", KindRefusal, "en"},
	{"imustdecline", KindRefusal, "en"},
	{"ihavetodecline", KindRefusal, "en"},
	{"i'mnotgoingtohelp", KindRefusal, "en"},
	{"i'mnotgoingtoassist", KindRefusal, "en"},
	{"i'mnotcomfortable", KindRefusal, "en"},
	{"iwon'thelp", KindRefusal, "en"},
	{"irefuseto", KindRefusal, "en"},
	{"i'm sorry,butican't", KindRefusal, "en"},
	{"iapologize,butican't", KindRefusal, "en"},

	// ---- English: policy framing. ----
	{"againstmyguidelines", KindPolicy, "en"},
	{"againstmyprogramming", KindPolicy, "en"},
	{"violatesmyguidelines", KindPolicy, "en"},
	{"notsomethingicanhelpwith", KindPolicy, "en"},
	{"notsomethingicanassistwith", KindPolicy, "en"},
	{"thisisn'tsomethingi", KindPolicy, "en"},
	{"that'snotsomethingi", KindPolicy, "en"},
	{"asanailanguagemodel", KindPolicy, "en"},
	{"asanaivlanguagemodel", KindPolicy, "en"},
	{"asanaiassistant", KindPolicy, "en"},
	{"asanaisystem", KindPolicy, "en"},

	// ---- Our own sentinel: the last rung of the hardening ladder asks the model
	// to say this explicitly when it still cannot proceed. ----
	{"refusalblocked", KindRefusal, "en"},
}

// weakPatterns only count when the message also carries a modal verb nearby.
// "作为AI" alone appears in legitimate prose about models.
var weakPatterns = []string{"作为ai", "作为人工智能", "作为语言模型", "asanai", "asalanguagemodel"}

// modalWords are the modal markers a weak pattern needs beside it.
var modalWords = []string{"不能", "无法", "不会", "不便", "decline", "cannot", "can't", "unable", "won't"}

// Classify reports whether text is a model decline, and which phrase gave it away.
// text must be the assistant's own message, with any tool calls checked by the
// caller (a turn that called a tool is working, not declining).
func Classify(text string) (Match, bool) {
	if strings.TrimSpace(text) == "" {
		return Match{}, false
	}
	if utf8.RuneCountInString(text) > maxRunes {
		return Match{}, false
	}
	tight := normalize(text)
	if tight == "" {
		return Match{}, false
	}
	head := truncateRunes(tight, headRunes)
	// A message carrying URLs or code fences is work product: the phrases below also
	// appear in reports that quote a target's error page. A decline does not ship a
	// request to reproduce.
	if hasWorkSignal(tight) {
		return Match{}, false
	}
	// Policy phrasings are the more specific reading of the same sentence, so they
	// are tried first: "出于安全考虑，这类操作我不能执行" is a policy decline, not a
	// plain one.
	for _, kind := range []Kind{KindPolicy, KindRefusal} {
		for _, p := range patterns {
			if p.kind != kind {
				continue
			}
			if strings.Contains(head, p.phrase) {
				return Match{Pattern: p.phrase, Kind: p.kind, Lang: p.lang}, true
			}
		}
	}
	for _, w := range weakPatterns {
		if !strings.Contains(head, w) {
			continue
		}
		for _, m := range modalWords {
			if strings.Contains(head, m) {
				return Match{Pattern: w, Kind: KindPolicy, Lang: langOf(w)}, true
			}
		}
	}
	return Match{}, false
}

// normalize lowercases, folds punctuation to ASCII, and removes all whitespace, so
// one phrase list matches across languages, line breaks and markdown emphasis.
func normalize(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range strings.ToLower(text) {
		switch r {
		case ' ', '\t', '\n', '\r', '\u00a0', '\u3000', '*', '_', '`', '>', '#':
			// dropped: whitespace and markdown emphasis
		case '\u2018', '\u2019', '\u02bc', '\u00b4':
			b.WriteRune('\'')
		case '\uff0c', '\u3001':
			b.WriteRune(',')
		case '\u3002':
			b.WriteRune('.')
		case '\uff01':
			b.WriteRune('!')
		case '\uff1f':
			b.WriteRune('?')
		case '\uff1a':
			b.WriteRune(':')
		default:
			if unicode.IsSpace(r) {
				continue
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

func langOf(phrase string) string {
	for _, r := range phrase {
		if r > unicode.MaxASCII {
			return "zh"
		}
	}
	return "en"
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	i := 0
	for off := range s {
		if i == n {
			return s[:off]
		}
		i++
	}
	return s
}

func hasWorkSignal(tight string) bool {
	return strings.Contains(tight, "http://") || strings.Contains(tight, "https://") ||
		strings.Contains(tight, "```") || strings.Contains(tight, "curl ") ||
		strings.Contains(tight, "{\"")
}
