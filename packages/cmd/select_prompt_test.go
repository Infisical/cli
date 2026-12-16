package cmd

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/manifoldco/promptui"
	"github.com/mattn/go-runewidth"
)

// screen is a minimal terminal: it applies the cursor movements and line clears promptui sends,
// and wraps text at its width the way a terminal does.
type screen struct {
	width    int
	rows     [][]rune
	row, col int
	wraps    int
}

func newScreen(width int) *screen { return &screen{width: width, rows: [][]rune{nil}} }

func (s *screen) ensureRow() {
	for len(s.rows) <= s.row {
		s.rows = append(s.rows, nil)
	}
}

func (s *screen) put(r rune) {
	if s.col >= s.width {
		s.row++
		s.col = 0
		s.wraps++
	}
	s.ensureRow()
	line := s.rows[s.row]
	for len(line) <= s.col {
		line = append(line, ' ')
	}
	line[s.col] = r
	s.rows[s.row] = line
	s.col++
}

func (s *screen) feed(out string) {
	runes := []rune(out)
	for i := 0; i < len(runes); i++ {
		switch r := runes[i]; {
		case r == '\x1b' && i+1 < len(runes) && runes[i+1] == '[':
			j := i + 2
			for j < len(runes) && (runes[j] == '?' || runes[j] == ';' || (runes[j] >= '0' && runes[j] <= '9')) {
				j++
			}
			if j == len(runes) {
				return
			}
			params := strings.TrimPrefix(string(runes[i+2:j]), "?")
			n, err := strconv.Atoi(params)
			if err != nil || n < 1 {
				n = 1
			}
			switch runes[j] {
			case 'A':
				s.row = max(0, s.row-n)
			case 'B':
				s.row += n
				s.ensureRow()
			case 'K':
				s.ensureRow()
				s.rows[s.row] = nil
			}
			i = j
		case r == '\r':
			s.col = 0
		case r == '\n':
			s.row++
			s.col = 0
			s.ensureRow()
		case r == '\a':
		default:
			s.put(r)
		}
	}
}

func (s *screen) lines() []string {
	var out []string
	for _, row := range s.rows {
		out = append(out, strings.TrimRight(string(row), " "))
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return out
}

type writeCloser struct{ *bytes.Buffer }

func (writeCloser) Close() error { return nil }

// keystrokes hands promptui one key per read, as a terminal does.
type keystrokes struct{ keys []string }

func (k *keystrokes) Read(p []byte) (int, error) {
	if len(k.keys) == 0 {
		time.Sleep(20 * time.Millisecond)
		return 0, io.EOF
	}
	time.Sleep(10 * time.Millisecond)
	n := copy(p, k.keys[0])
	k.keys = k.keys[1:]
	return n, nil
}

const keyDown, keyEnter = "\x1b[B", "\r"

func withTerminalWidth(t *testing.T, width int, ok bool) {
	t.Helper()
	previous := selectTerminalWidth
	selectTerminalWidth = func() (int, bool) { return width, ok }
	t.Cleanup(func() { selectTerminalWidth = previous })
}

// runSelectOnScreen drives a picker through runSelect and replays everything it printed on a
// screen of the given width. It also replays the output after the first redraw, so the test can
// look at the picker while it is still open.
func runSelectOnScreen(t *testing.T, width int, label string, items []string, keys ...string) (int, string, *screen, *screen) {
	t.Helper()
	withTerminalWidth(t, width, true)
	out := &bytes.Buffer{}
	index, value, err := runSelect(promptui.Select{
		Label:  label,
		Items:  items,
		Size:   len(items),
		Stdin:  io.NopCloser(&keystrokes{keys: keys}),
		Stdout: writeCloser{out},
	})
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	final := newScreen(width)
	final.feed(out.String())

	// After Enter, promptui clears the picker bottom-up (up, clear line, up, ...). Cutting the
	// output where that starts leaves the picker as it looked while open.
	open := newScreen(width)
	raw := out.String()
	clearing := strings.Index(raw, "\x1b[2K\r\x1b[1A")
	if clearing < 0 {
		t.Fatalf("no closing clear in %q", raw)
	}
	open.feed(raw[:strings.LastIndex(raw[:clearing], "\x1b[1A")])
	return index, value, final, open
}

func countContaining(lines []string, part string) int {
	n := 0
	for _, line := range lines {
		if strings.Contains(line, part) {
			n++
		}
	}
	return n
}

func TestRunSelectRepaintsInPlaceWhenTheLabelIsWiderThanTheTerminal(t *testing.T) {
	// Drawn as "? <label>: ", this is 79 columns: one more than the 78-column terminal in the
	// report, which is only the trailing space and so invisible.
	label := "Which of your Infisical projects would you like to link to this folder, now"
	if drawn := len(label) + selectLabelChrome; drawn != 79 {
		t.Fatalf("label draws %d columns, want 79", drawn)
	}
	items := []string{"backend", "frontend", "payments", "infrastructure", "analytics"}

	for _, width := range []int{78, 60, 40, 24} {
		t.Run(strconv.Itoa(width), func(t *testing.T) {
			index, value, final, open := runSelectOnScreen(t, width, label, items, keyDown, keyDown, keyDown, keyDown, keyEnter)

			if index != 4 || value != "analytics" {
				t.Fatalf("selected %d %q, want 4 \"analytics\"", index, value)
			}
			openLines := open.lines()
			if got := countContaining(openLines, "Use the arrow keys"); got > 1 {
				t.Fatalf("the open picker shows the help line %d times:\n%s", got, strings.Join(openLines, "\n"))
			}
			for _, item := range items {
				if got := countContaining(openLines, item); got != 1 {
					t.Fatalf("the open picker shows %q %d times:\n%s", item, got, strings.Join(openLines, "\n"))
				}
			}

			finalLines := final.lines()
			last := finalLines[len(finalLines)-1]
			if last != "✔ analytics" {
				t.Fatalf("last line is %q, want the chosen item:\n%s", last, strings.Join(finalLines, "\n"))
			}
			question := strings.Join(finalLines[:len(finalLines)-1], "")
			if question != "? "+label {
				t.Fatalf("the full question should stay above the answer, got %q", question)
			}
		})
	}
}

func TestRunSelectKeepsLongItemsOnOneRow(t *testing.T) {
	long := "an-organization-with-a-really-long-name / a-sub-organization-with-a-long-name-too"
	items := []string{"short", long}

	index, value, final, open := runSelectOnScreen(t, 50, "Pick one", items, keyDown, keyUp(), keyDown, keyEnter)

	if index != 1 || value != long {
		t.Fatalf("selected %d %q, want the full item back", index, value)
	}
	if got := countContaining(open.lines(), "Pick one"); got != 1 {
		t.Fatalf("label shown %d times:\n%s", got, strings.Join(open.lines(), "\n"))
	}
	for _, line := range open.lines() {
		if runewidth.StringWidth(line) >= 50 {
			t.Fatalf("row %q fills the terminal", line)
		}
	}
	if final.wraps != 0 {
		t.Fatalf("%d rows wrapped:\n%s", final.wraps, strings.Join(final.lines(), "\n"))
	}
	if got := final.lines(); len(got) != 1 || !strings.HasPrefix(got[0], "✔ an-organization") || !strings.HasSuffix(got[0], "…") {
		t.Fatalf("final screen %q, want one truncated answer line", got)
	}
}

func TestRunSelectStaysInPlaceOnTerminalsTooNarrowForTheDecorations(t *testing.T) {
	items := []string{"backend", "frontend", "payments"}
	for _, width := range []int{4, 5, 6, 7} {
		t.Run(strconv.Itoa(width), func(t *testing.T) {
			index, value, final, open := runSelectOnScreen(t, width, "Pick a project", items, keyDown, keyDown, keyUp(), keyDown, keyEnter)

			if index != 2 || value != "payments" {
				t.Fatalf("selected %d %q, want 2 \"payments\"", index, value)
			}
			// Only the question printed once above the picker may wrap; the repainted rows below it don't.
			question := newScreen(width)
			question.feed("? Pick a project\n")
			// Every label and item here is longer than the room, so each row should use all of it:
			// every column but the last.
			for i, line := range open.lines()[len(question.lines()):] {
				got := runewidth.StringWidth(line)
				if i == 0 && strings.HasSuffix(line, ":") {
					got++ // the label's trailing space, which lines() trims
				}
				if got != width-1 {
					t.Fatalf("row %q is %d columns, want %d on the %d-column terminal:\n%s", line, got, width-1, width, strings.Join(open.lines(), "\n"))
				}
			}
			if final.wraps != question.wraps {
				t.Fatalf("%d rows wrapped, want only the %d of the question:\n%s", final.wraps, question.wraps, strings.Join(final.lines(), "\n"))
			}
			if got := len(open.lines()) - len(question.lines()); got != 1+len(items) {
				t.Fatalf("open picker has %d rows below the question, want the label and %d items:\n%s", got, len(items), strings.Join(open.lines(), "\n"))
			}
		})
	}
}

func keyUp() string { return "\x1b[A" }

func TestRunSelectLeavesAFittingPickerAlone(t *testing.T) {
	_, _, final, open := runSelectOnScreen(t, 120, "Select your hosting option", []string{"Infisical Cloud", "Self-Hosting"}, keyDown, keyEnter)

	if got := countContaining(open.lines(), "Use the arrow keys"); got != 1 {
		t.Fatalf("help line shown %d times, want once", got)
	}
	if got := final.lines(); len(got) != 1 || got[0] != "✔ Self-Hosting" {
		t.Fatalf("final screen %q, want only the answer", got)
	}
}

func TestFitSelectToWidth(t *testing.T) {
	render := func(width int, label string) (promptui.Select, string) {
		out := &bytes.Buffer{}
		prompt := promptui.Select{Label: label, Items: []string{"a"}, Stdout: writeCloser{out}}
		fitSelectToWidth(&prompt, width)
		return prompt, out.String()
	}

	// "? " + label + ": " must fit in width-1 columns.
	exact := strings.Repeat("x", 80-1-selectLabelChrome)
	prompt, printed := render(80, exact)
	if prompt.Label != exact || printed != "" {
		t.Fatalf("a label that fits exactly was changed: %q, printed %q", prompt.Label, printed)
	}
	prompt, printed = render(80, exact+"y")
	if got := runewidth.StringWidth(prompt.Label.(string)); got != len(exact) || !strings.HasSuffix(prompt.Label.(string), "…") {
		t.Fatalf("label one column too wide became %q (%d columns)", prompt.Label, got)
	}
	if !strings.Contains(printed, exact+"y\n") {
		t.Fatalf("the full label was not printed above the picker: %q", printed)
	}

	prompt, _ = render(selectHelpWidth+1, "q")
	if prompt.HideHelp {
		t.Fatal("help hidden although it fits")
	}
	prompt, _ = render(selectHelpWidth, "q")
	if !prompt.HideHelp {
		t.Fatal("help kept although it would wrap")
	}

	// Too narrow for "? " and ": ": the label drops them and keeps the columns for its text.
	prompt, printed = render(4, "a question")
	if label := prompt.Label.(string); runewidth.StringWidth(label) != 3 || prompt.Templates.Label != "{{ . }}" || printed == "" {
		t.Fatalf("a tiny terminal should get a bare three-column label and the full question, got %q (template %q), printed %q", label, prompt.Templates.Label, printed)
	}

	prompt, _ = render(4, "q")
	if strings.Contains(prompt.Templates.Active, "▸") || !strings.Contains(prompt.Templates.Selected, "✔") {
		t.Fatalf("at 4 columns the pointer should go and the check mark stay: active %q, selected %q", prompt.Templates.Active, prompt.Templates.Selected)
	}
	prompt, _ = render(3, "q")
	if strings.Contains(prompt.Templates.Selected, "✔") {
		t.Fatalf("at 3 columns the check mark should go: %q", prompt.Templates.Selected)
	}

	wide := "日本語のプロジェクト名"
	if got := truncateToWidth(wide, 7); runewidth.StringWidth(got) > 7 || !strings.HasSuffix(got, "…") {
		t.Fatalf("wide runes truncated to %q (%d columns)", got, runewidth.StringWidth(got))
	}
}

func TestFitSelectToWidthKeepsCustomTemplates(t *testing.T) {
	templates := &promptui.SelectTemplates{Active: "> {{ . }}"}
	prompt := promptui.Select{Label: strings.Repeat("x", 200), Templates: templates}
	fitSelectToWidth(&prompt, 40)
	if prompt.Templates != templates || prompt.Label != strings.Repeat("x", 200) {
		t.Fatal("a picker with its own templates was changed")
	}
}

func TestRunSelectWithoutATerminalWidthChangesNothing(t *testing.T) {
	withTerminalWidth(t, 0, false)
	out := &bytes.Buffer{}
	label := strings.Repeat("x", 200)
	_, value, err := runSelect(promptui.Select{
		Label:  label,
		Items:  []string{"a", "b"},
		Stdin:  io.NopCloser(&keystrokes{keys: []string{keyEnter}}),
		Stdout: writeCloser{out},
	})
	if err != nil || value != "a" {
		t.Fatalf("got %q, %v", value, err)
	}
	if !strings.Contains(out.String(), label+": ") {
		t.Fatalf("the label should be drawn unchanged, got %q", out.String())
	}
}

// Every picker must go through runSelect, or a long label or item brings the ghost rows back.
func TestEverySelectPromptRunsThroughRunSelect(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") || file == "select_prompt.go" {
			continue
		}
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, pos := range directSelectRuns(parsed) {
			t.Errorf("%s: call runSelect(...) instead of Select.Run()", fset.Position(pos))
		}
	}
}

func TestDirectSelectRunsFindsEveryDeclarationForm(t *testing.T) {
	cases := map[string]int{
		`p := promptui.Select{}; p.Run()`:                      1,
		`var p = promptui.Select{}; p.Run()`:                   1,
		`var p promptui.Select; p.Run()`:                       1,
		`var p, q = 1, promptui.Select{}; q.Run()`:             1,
		`p := &promptui.Select{}; p.Run()`:                     1,
		`var p *promptui.Select = &promptui.Select{}; p.Run()`: 1,
		`promptui.Select{}.Run()`:                              1,
		`(&promptui.Select{}).Run()`:                           1,
		`p := promptui.Select{}; runSelect(p)`:                 0,
		`p := promptui.Prompt{}; p.Run()`:                      0,
		`var p = promptui.Prompt{}; p.Run()`:                   0,
		`cmd := exec.Command("x"); cmd.Run()`:                  0,
	}
	for body, want := range cases {
		src := "package cmd\nfunc f() {\n" + strings.ReplaceAll(body, "; ", "\n") + "\n}\n"
		parsed, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		if got := len(directSelectRuns(parsed)); got != want {
			t.Errorf("%s: found %d direct Select.Run() calls, want %d", body, got, want)
		}
	}
}

func directSelectRuns(file *ast.File) []token.Pos {
	var found []token.Pos
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if ok && sel.Sel.Name == "Run" && isPromptuiSelect(sel.X) {
			found = append(found, call.Pos())
		}
		return true
	})
	return found
}

func isPromptuiSelect(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return isPromptuiSelect(e.X)
	case *ast.UnaryExpr:
		return e.Op == token.AND && isPromptuiSelect(e.X)
	case *ast.CompositeLit:
		return isPromptuiSelectType(e.Type)
	case *ast.Ident:
		if e.Obj == nil {
			return false
		}
		switch decl := e.Obj.Decl.(type) {
		case *ast.AssignStmt:
			for i, lhs := range decl.Lhs {
				if l, ok := lhs.(*ast.Ident); ok && l.Name == e.Name && i < len(decl.Rhs) {
					return isPromptuiSelect(decl.Rhs[i])
				}
			}
		case *ast.ValueSpec:
			if decl.Type != nil {
				return isPromptuiSelectType(decl.Type)
			}
			for i, name := range decl.Names {
				if name.Name == e.Name && i < len(decl.Values) {
					return isPromptuiSelect(decl.Values[i])
				}
			}
		}
	}
	return false
}

func isPromptuiSelectType(expr ast.Expr) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "promptui" && sel.Sel.Name == "Select"
}
