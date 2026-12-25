package cmd

import (
	"fmt"
	"io"
	"os"
	"text/template"

	"github.com/manifoldco/promptui"
	"github.com/mattn/go-runewidth"
	"golang.org/x/term"
)

// promptui repaints a picker by moving the cursor up one row for every line it wrote. A line
// wider than the terminal wraps onto a second row the repaint doesn't know about, so each
// keypress leaves a stale row behind. Keeping every line within the terminal width avoids that.

var selectTerminalWidth = func() (int, bool) {
	width, _, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || width <= 0 {
		return 0, false
	}
	return width, true
}

// Widths of the fixed parts promptui draws around the text: "? " and ": " around the label,
// the page marker it always puts before an item, the pointer or its indent after that marker,
// the check mark before the chosen item, and the default help line.
const (
	selectLabelChrome    = 4
	selectPageMarker     = 2
	selectPointer        = 2
	selectSelectedChrome = 2
	selectHelpWidth      = 40
)

func runSelect(prompt promptui.Select) (int, string, error) {
	if width, ok := selectTerminalWidth(); ok {
		fitSelectToWidth(&prompt, width)
	}
	return prompt.Run()
}

// On a terminal too narrow for the decorations, they are dropped rather than the text, so every
// row still fits. The active item stays underlined when its pointer goes.
func fitSelectToWidth(prompt *promptui.Select, width int) {
	if prompt.Templates != nil {
		return
	}
	// Some terminals wrap as soon as the last column is written, so it stays empty.
	usable := width - 1

	labelTemplate := fmt.Sprintf("%s {{ . }}: ", promptui.IconInitial)
	labelBudget := usable - selectLabelChrome
	if labelBudget < 1 {
		labelTemplate = "{{ . }}"
		labelBudget = usable
	}
	label := fmt.Sprint(prompt.Label)
	if runewidth.StringWidth(label) > labelBudget {
		// The full question is printed once, where it may wrap safely: it is never repainted.
		fmt.Fprintf(selectOutput(prompt), "%s %s\n", promptui.IconInitial, label)
		prompt.Label = truncateToWidth(label, labelBudget)
	}

	if selectHelpWidth > usable {
		prompt.HideHelp = true
	}

	active := fmt.Sprintf("%s {{ fitItem . | underline }}", promptui.IconSelect)
	inactive := "  {{ fitItem . }}"
	itemBudget := usable - selectPageMarker - selectPointer
	if itemBudget < 1 {
		active = "{{ fitItem . | underline }}"
		inactive = "{{ fitItem . }}"
		itemBudget = usable - selectPageMarker
	}
	selected := fmt.Sprintf(`{{ "%s" | green }} {{ fitSelected . | faint }}`, promptui.IconGood)
	selectedBudget := usable - selectSelectedChrome
	if selectedBudget < 1 {
		selected = "{{ fitSelected . | faint }}"
		selectedBudget = usable
	}

	funcs := template.FuncMap{}
	for name, fn := range promptui.FuncMap {
		funcs[name] = fn
	}
	funcs["fitItem"] = func(item interface{}) string {
		return truncateToWidth(fmt.Sprint(item), itemBudget)
	}
	funcs["fitSelected"] = func(item interface{}) string {
		return truncateToWidth(fmt.Sprint(item), selectedBudget)
	}

	prompt.Templates = &promptui.SelectTemplates{
		FuncMap:  funcs,
		Label:    labelTemplate,
		Active:   active,
		Inactive: inactive,
		Selected: selected,
	}
}

func selectOutput(prompt *promptui.Select) io.Writer {
	if prompt.Stdout != nil {
		return prompt.Stdout
	}
	return os.Stdout
}

func truncateToWidth(text string, width int) string {
	if width < 1 {
		width = 1
	}
	if runewidth.StringWidth(text) <= width {
		return text
	}
	return runewidth.Truncate(text, width, "…")
}
