package agent

import (
	"bufio"
	"strings"
	"testing"
	"time"
)

// A hostile Redis-compatible server can announce a gigabyte bulk or a billion
// array elements. The reader must reject the declared length before allocating,
// and must not recurse without bound.
func TestReadRESPRejectsOversizedBulk(t *testing.T) {
	done := make(chan error, 1)
	go func() {
		_, err := readRESP(bufio.NewReader(strings.NewReader("$999999999\r\n")), 0)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("oversized bulk returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("oversized bulk did not fail fast")
	}
}

func TestReadRESPRejectsOversizedArray(t *testing.T) {
	if _, err := readRESP(bufio.NewReader(strings.NewReader("*999999999\r\n")), 0); err == nil {
		t.Fatal("oversized array must fail")
	}
}

func TestReadRESPRejectsNonNumericLengths(t *testing.T) {
	for _, payload := range []string{"$abc\r\n", "*x\r\n"} {
		if _, err := readRESP(bufio.NewReader(strings.NewReader(payload)), 0); err == nil {
			t.Fatalf("payload %q must fail", payload)
		}
	}
}

// A legitimate nested array (CONFIG GET returns one) still parses.
func TestReadRESPAllowsNestedArrayWithinLimits(t *testing.T) {
	payload := "*2\r\n*2\r\n$3\r\nmax\r\n$3\r\n100\r\n$3\r\napp\r\n"
	got, err := readRESP(bufio.NewReader(strings.NewReader(payload)), 0)
	if err != nil {
		t.Fatal(err)
	}
	if got != "max\r\n100\r\napp" {
		t.Fatalf("nested array decoded as %q", got)
	}
}

// Nesting is still capped: a fourth level is refused rather than recursed into.
func TestReadRESPRejectsDeepNesting(t *testing.T) {
	payload := "*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n$1\r\na\r\n"
	if _, err := readRESP(bufio.NewReader(strings.NewReader(payload)), 0); err == nil {
		t.Fatal("deep nesting must fail")
	}
}
