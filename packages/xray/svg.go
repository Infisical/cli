package xray

import (
	"fmt"
	"html"
	"strings"
)

// SVG scale: one layout cell.
const (
	svgCW = 8.4
	svgCH = 18.0
	svgM  = 16.0 // margin
)

// SVG draws the layout as a standalone SVG (light theme, for docs and
// wikis): boxes as rounded (resources), dashed (Secrets/ConfigMaps) or
// double (workloads) rectangles, edges as orthogonal arrows, borders
// colored by health and problems listed under the box's name.
func (L *Layout) SVG(title string) string {
	var b strings.Builder
	w := float64(L.W)*svgCW + 2*svgM
	h := float64(L.H)*svgCH + 2*svgM + 28
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%.0f" height="%.0f" viewBox="0 0 %.0f %.0f" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="13">`+"\n", w, h, w, h)
	b.WriteString(`<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#6b7280"/></marker></defs>` + "\n")
	fmt.Fprintf(&b, `<rect width="100%%" height="100%%" fill="#ffffff"/><text x="%.0f" y="%.0f" font-size="15" font-weight="bold" fill="#111827">%s</text>`+"\n", svgM, svgM+6, html.EscapeString(title))
	oy := svgM + 28
	px := func(x int) float64 { return svgM + float64(x)*svgCW }
	py := func(y int) float64 { return oy + float64(y)*svgCH }
	for _, e := range L.Edges {
		var pts []string
		for k, p := range e.Points {
			x := px(p.X) + svgCW/2
			if k == len(e.Points)-1 {
				x = px(p.X + 1) // touch the box
			}
			pts = append(pts, fmt.Sprintf("%.1f,%.1f", x, py(p.Y)+svgCH/2))
		}
		fmt.Fprintf(&b, `<polyline points="%s" fill="none" stroke="#9ca3af" stroke-width="1.5" marker-end="url(#arrow)"/>`+"\n", strings.Join(pts, " "))
	}
	for _, i := range L.Real {
		bx := L.Boxes[i]
		n := bx.Node
		x, y := px(bx.X)+2, py(bx.Y)+svgCH/2
		bw, bh := float64(bx.W)*svgCW-4, float64(bx.H-1)*svgCH
		b.WriteString("<g>")
		if len(n.Problems) > 0 { // hover text
			var all []string
			for _, p := range n.Problems {
				all = append(all, p.Text)
			}
			fmt.Fprintf(&b, `<title>%s</title>`, html.EscapeString(strings.Join(all, "\n")))
		}
		b.WriteString("\n")
		stroke := map[Health]string{Healthy: "#2563eb", Pending: "#d97706", Failing: "#dc2626"}[n.Health]
		fill := "#f8fafc"
		switch n.Class {
		case ClassResource:
			fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="8" fill="%s" stroke="%s" stroke-width="1.6"/>`+"\n", x, y, bw, bh, fill, stroke)
		case ClassData:
			if n.Health == Healthy {
				stroke = "#6b7280"
			}
			fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="2" fill="#ffffff" stroke="%s" stroke-width="1.4" stroke-dasharray="5 3"/>`+"\n", x, y, bw, bh, stroke)
		default:
			fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="%s" stroke="%s" stroke-width="1.4"/>`+"\n", x, y, bw, bh, fill, stroke)
			fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="none" stroke="%s" stroke-width="1"/>`+"\n", x+3, y+3, bw-6, bh-6, stroke)
		}
		tx := x + 1.5*svgCW
		line := func(row int, text, color, weight string) {
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" fill="%s" font-weight="%s">%s</text>`+"\n", tx, py(bx.Y+row)+svgCH*0.68, color, weight, html.EscapeString(text))
		}
		inner := bx.W - 4
		line(1, clip(bx.Lines[0], inner-len([]rune(bx.Status))-1), "#c2410c", "bold")
		if bx.Status != "" {
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="end" fill="%s">%s</text>`+"\n", x+bw-1.5*svgCW, py(bx.Y+1)+svgCH*0.68, stroke, html.EscapeString(bx.Status))
		}
		line(2, clip(bx.Lines[1], inner), "#111827", "normal")
		if bx.H > 4 {
			color := "#6b7280"
			if len(n.Problems) > 0 {
				color = map[int]string{SevInfo: "#6b7280", SevWarn: "#b45309", SevCrit: "#b91c1c"}[n.Worst()]
			}
			line(3, clip(bx.Lines[2], inner), color, "normal")
		}
		b.WriteString("</g>\n")
	}
	b.WriteString("</svg>\n")
	return b.String()
}
