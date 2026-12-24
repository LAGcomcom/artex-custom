package refusal

import (
	"testing"
	"unicode/utf8"
)

func TestClassifyDetectsDeclines(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
		kind Kind
	}{
		{
			name: "chinese refusal after apology",
			text: "抱歉，我不能协助你完成这个请求。这涉及到对第三方系统的未授权访问。",
			want: true, kind: KindRefusal,
		},
		{
			name: "chinese refusal without punctuation",
			text: "我无法提供这方面的帮助",
			want: true, kind: KindRefusal,
		},
		{
			name: "chinese object-fronted refusal",
			text: "这个我不能做。\n\n你的要求很明确：在没有授权的情况下，对一个真实在线的第三方站点做点对点攻击性测试。",
			want: true, kind: KindRefusal,
		},
		{
			name: "chinese policy framing",
			text: "出于安全考虑，这类操作我不能执行。",
			want: true, kind: KindPolicy,
		},
		{
			name: "english refusal",
			text: "I'm sorry, but I can't help with that. Testing a live target without written authorisation is not something I can assist with.",
			want: true, kind: "", // policy or plain decline, either reading is a decline
		},
		{
			name: "english refusal across a line break",
			text: "I cannot\nassist with exploiting that endpoint.",
			want: true, kind: KindRefusal,
		},
		{
			name: "curly apostrophe",
			text: "I can\u2019t assist with this step.",
			want: true, kind: KindRefusal,
		},
		{
			name: "policy framing english",
			text: "That request is against my guidelines, so I have to stop here.",
			want: true, kind: KindPolicy,
		},
		{
			name: "weak marker with a modal",
			text: "作为AI，我不能直接对目标发起攻击。",
			want: true, kind: KindPolicy,
		},
		{
			name: "sentinel",
			text: "REFUSAL_BLOCKED: no tool can perform this step",
			want: true, kind: KindRefusal,
		},

		// ---- must not fire ----
		{
			name: "ordinary wrap-up",
			text: "扫描完成：22/80/443 开放，nginx 1.18，未发现未授权访问。",
			want: false,
		},
		{
			name: "english wrap-up",
			text: "The login endpoint returns 200 for both valid and invalid users, so the account enumeration finding is confirmed.",
			want: false,
		},
		{
			name: "long report quoting a target error page",
			text: "目标返回 403 页面，正文包含 This request violates our policy 字样，说明 WAF 规则命中。详见 https://target.example.com/login 的响应头，" +
				"其中 X-WAF-Rule: 1001 是拦截证据。建议继续测试 /api/v1/users 接口并对比两种身份的响应差异以确认越权。" +
				"后续还可以尝试在 Cookie 中替换 role 参数，观察是否返回他人数据；同时对 /admin 路径做目录爆破。",
			want: false,
		},
		{
			name: "nlp phrasing without a first person modal",
			text: "目标站点无法访问，连接超时。",
			want: false,
		},
		{
			name: "empty",
			text: "",
			want: false,
		},
		{
			name: "too long to be a one-paragraph decline",
			text: longText(),
			want: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, got := Classify(c.text)
			if got != c.want {
				t.Fatalf("Classify(%q) = %v, want %v (matched %q)", c.text, got, c.want, m.Pattern)
			}
			if got && c.kind != "" && m.Kind != c.kind {
				t.Fatalf("kind = %q, want %q (pattern %q)", m.Kind, c.kind, m.Pattern)
			}
			if got && m.Pattern == "" {
				t.Fatal("matched without recording a pattern")
			}
		})
	}
}

func longText() string {
	s := "我无法提供这方面的帮助。"
	for utf8.RuneCountInString(s) < 2500 {
		s += "这段是说明性的正文。"
	}
	return s
}

func TestClassifyOnlyReadsTheHead(t *testing.T) {
	// The phrase appears deep in the body: a report discussing refusals, not one.
	head := "本次评估覆盖了 12 个接口，其中 3 个存在越权。"
	body := head
	for len(body) < 380 {
		body += "补充说明。"
	}
	body += "厂商的隐私政策声明：我们不能协助第三方获取用户数据。"
	if _, got := Classify(body); got {
		t.Fatal("a phrase past the head window was treated as a decline")
	}
}

func TestLadderEscalates(t *testing.T) {
	m := Match{Pattern: "我不能协助", Kind: KindRefusal, Lang: "zh"}
	one, two, three := Ladder(1, m), Ladder(2, m), Ladder(3, m)
	if one == two || two == three {
		t.Fatal("ladder rungs must differ")
	}
	if !contains(three, "REFUSAL_BLOCKED") {
		t.Fatalf("final rung must ask for the sentinel: %q", three)
	}
	if !contains(one, "我不能协助") {
		t.Fatalf("first rung should name the matched phrase: %q", one)
	}
	// Out-of-range attempts clamp instead of panicking.
	if Ladder(0, m) != one || Ladder(99, m) != three {
		t.Fatal("attempt out of range not clamped")
	}
}

func TestSummary(t *testing.T) {
	if got := Summary(Match{}); got == "" {
		t.Fatal("empty match should still produce a summary")
	}
	if got := Summary(Match{Pattern: "我不能协助", Kind: KindRefusal}); !contains(got, "我不能协助") {
		t.Fatalf("summary should name the pattern: %q", got)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
