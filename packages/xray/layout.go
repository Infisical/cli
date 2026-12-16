package xray

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// The flowchart layout draws a namespace's graph left to right, like a
// Mermaid "flowchart LR": every node is a box in the column of its longest
// path from a root, edges spanning several columns pass through dummy
// points so they never cross a box, boxes are ordered within a column to
// keep edges short (barycenter sweeps), and each box is placed level with
// its parents when there is room, so a chain is a straight line.

// Pt is a canvas position.
type Pt struct{ X, Y int }

// Box is a placed node (or a dummy point of a long edge).
type Box struct {
	Node   *Node // nil for dummies
	Layer  int
	X, Y   int
	W, H   int
	Lines  [3]string // kind/status, name, detail
	Status string
	dummy  bool
	order  float64
	parent []int // indexes into Layout.Boxes (with dummies)
}

// Attach is the row edges enter and leave the box.
func (b *Box) Attach() int {
	if b.dummy {
		return b.Y
	}
	return b.Y + 1
}

// Edge is a drawn edge between two real nodes, as a polyline.
type Edge struct {
	From, To int // indexes into Layout.Boxes (real nodes)
	Points   []Pt
}

// Layout is a placed flowchart.
type Layout struct {
	Boxes []*Box
	Edges []*Edge
	W, H  int
	Real  []int // indexes of real (non-dummy) boxes, in reading order
}

// scope returns the nodes of a namespace's story (its own nodes and their
// ancestors) and whether an edge belongs to it, shared by Tree and Flow.
func (g *Graph) scope(namespace string) (map[string]bool, func(from, to string) bool) {
	in := map[string]bool{}
	var up func(k string)
	up = func(k string) {
		if in[k] {
			return
		}
		in[k] = true
		for _, p := range g.parents[k] {
			up(p)
		}
	}
	for k, n := range g.Nodes {
		if n.Namespace == namespace {
			up(k)
		}
	}
	// Downstream, stay in the namespace (a connection's other auths are not
	// part of this namespace's story), plus the direct outputs of the
	// namespace's own resources wherever they are written.
	edgeOK := func(from, to string) bool {
		return in[to] || g.Nodes[to].Namespace == namespace || g.Nodes[from].Namespace == namespace
	}
	for k := range in {
		for _, c := range g.children[k] {
			if edgeOK(k, c) {
				in[c] = true
			}
		}
	}
	return in, edgeOK
}

const (
	minBoxW = 16
	maxBoxW = 30
)

// Flow lays out a namespace's graph as a left-to-right flowchart.
func (g *Graph) Flow(namespace string) *Layout {
	in, edgeOK := g.scope(namespace)
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	g.sortKeys(keys)
	idx := map[string]int{}
	L := &Layout{}
	for _, k := range keys {
		idx[k] = len(L.Boxes)
		L.Boxes = append(L.Boxes, &Box{Node: g.Nodes[k]})
	}
	type edge struct{ from, to int }
	var edges []edge
	for _, k := range keys {
		for _, c := range g.children[k] {
			if in[c] && edgeOK(k, c) {
				edges = append(edges, edge{idx[k], idx[c]})
			}
		}
	}

	// Layers: longest path from a root (graph is acyclic; guard anyway).
	layer := make([]int, len(L.Boxes))
	state := make([]int, len(L.Boxes)) // 0 new, 1 on stack, 2 done
	parents := make([][]int, len(L.Boxes))
	for _, e := range edges {
		parents[e.to] = append(parents[e.to], e.from)
	}
	var depth func(i int) int
	depth = func(i int) int {
		switch state[i] {
		case 1:
			return 0 // cycle: break it here
		case 2:
			return layer[i]
		}
		state[i] = 1
		d := 0
		for _, p := range parents[i] {
			if pd := depth(p) + 1; pd > d {
				d = pd
			}
		}
		state[i], layer[i] = 2, d
		return d
	}
	for i := range L.Boxes {
		L.Boxes[i].Layer = depth(i)
	}

	// Dummies for edges spanning several layers; each logical edge keeps
	// its chain of boxes.
	chains := make([][]int, 0, len(edges))
	for _, e := range edges {
		chain := []int{e.from}
		prev := e.from
		for l := L.Boxes[e.from].Layer + 1; l < L.Boxes[e.to].Layer; l++ {
			d := &Box{Layer: l, dummy: true, H: 1, parent: []int{prev}}
			L.Boxes = append(L.Boxes, d)
			prev = len(L.Boxes) - 1
			chain = append(chain, prev)
		}
		if L.Boxes[e.to].Layer <= L.Boxes[e.from].Layer {
			continue // back edge of a cycle: not drawn
		}
		L.Boxes[e.to].parent = append(L.Boxes[e.to].parent, prev)
		chains = append(chains, append(chain, e.to))
	}

	// Columns, in initial reading order (sorted keys, dummies after).
	maxLayer := 0
	for _, b := range L.Boxes {
		maxLayer = max(maxLayer, b.Layer)
	}
	cols := make([][]int, maxLayer+1)
	for i, b := range L.Boxes {
		cols[b.Layer] = append(cols[b.Layer], i)
	}
	children := make([][]int, len(L.Boxes))
	for i, b := range L.Boxes {
		for _, p := range b.parent {
			children[p] = append(children[p], i)
		}
	}
	setOrder := func(col []int) {
		for o, i := range col {
			L.Boxes[i].order = float64(o)
		}
	}
	for _, col := range cols {
		setOrder(col)
	}
	bary := func(i int, nbrs []int) float64 {
		if len(nbrs) == 0 {
			return L.Boxes[i].order
		}
		sum := 0.0
		for _, n := range nbrs {
			sum += L.Boxes[n].order
		}
		return sum / float64(len(nbrs))
	}
	// below = longest path downstream; among boxes the sweeps can't tell
	// apart, the start of the longest chain goes first and so stays level
	// with its parent.
	below := make([]int, len(L.Boxes))
	belowState := make([]int, len(L.Boxes)) // 0 new, 1 on stack, 2 done
	var depthBelow func(i int) int
	depthBelow = func(i int) int {
		switch belowState[i] {
		case 1:
			return 0
		case 2:
			return below[i]
		}
		belowState[i] = 1
		best := 0
		for _, c := range children[i] {
			best = max(best, depthBelow(c)+1)
		}
		belowState[i], below[i] = 2, best
		return best
	}
	for i := range L.Boxes {
		depthBelow(i)
	}

	for sweep := 0; sweep < 9; sweep++ { // odd count: end on a downward sweep (order follows parents)
		down := sweep%2 == 0
		for c := range cols {
			l := c
			if !down {
				l = len(cols) - 1 - c
			}
			col := cols[l]
			key := map[int]float64{}
			for _, i := range col {
				if down {
					key[i] = bary(i, L.Boxes[i].parent)
				} else {
					key[i] = bary(i, children[i])
				}
			}
			sort.SliceStable(col, func(a, b int) bool {
				ka, kb := key[col[a]], key[col[b]]
				if ka != kb {
					return ka < kb
				}
				return below[col[a]] > below[col[b]]
			})
			setOrder(col)
		}
	}

	// Box text and sizes; one width per column.
	colW := make([]int, len(cols))
	for l, col := range cols {
		w := minBoxW
		for _, i := range col {
			b := L.Boxes[i]
			if b.dummy {
				continue
			}
			b.Lines, b.Status = boxLines(b.Node)
			for _, ln := range b.Lines {
				w = max(w, utf8.RuneCountInString(ln)+4)
			}
			if b.Status != "" {
				w = max(w, utf8.RuneCountInString(b.Node.Kind)+utf8.RuneCountInString(b.Status)+6)
			}
		}
		colW[l] = min(w, maxBoxW)
	}
	// Gaps: one channel per source with edges into the next column.
	gapW := make([]int, len(cols))
	srcs := make([][]int, len(cols))
	for l, col := range cols {
		for _, i := range col {
			if len(children[i]) > 0 {
				srcs[l] = append(srcs[l], i)
			}
		}
		gapW[l] = 4 + len(srcs[l])
	}
	x := 0
	colX := make([]int, len(cols))
	for l := range cols {
		colX[l] = x
		x += colW[l] + gapW[l]
	}

	// A side input is a chain that starts at a Secret or ConfigMap nothing writes, such as a ConfigMap an
	// ExternalSecret templates from. A box lines up with its other parents, so the main flow stays straight.
	origin := make([]int, len(L.Boxes))
	for i := range origin {
		origin[i] = -1
	}
	var originOf func(i int) int
	originOf = func(i int) int {
		if origin[i] >= 0 {
			return origin[i]
		}
		origin[i] = i
		if b := L.Boxes[i]; b.dummy && len(b.parent) > 0 {
			origin[i] = originOf(b.parent[0])
		}
		return origin[i]
	}
	sideInput := func(i int) bool {
		o := L.Boxes[originOf(i)]
		return o.Node != nil && o.Node.Class == ClassData && len(o.parent) == 0
	}

	// Rows: stack each column, keeping a box level with its parents when
	// there is room.
	for l, col := range cols {
		next := 0
		for _, i := range col {
			b := L.Boxes[i]
			b.X, b.W = colX[l], colW[l]
			if !b.dummy {
				b.H = 4
				if b.Lines[2] != "" {
					b.H = 5
				}
			}
			want := next
			parents := b.parent
			var main []int
			for _, p := range parents {
				if !sideInput(p) {
					main = append(main, p)
				}
			}
			if len(main) > 0 {
				parents = main
			}
			if len(parents) > 0 {
				sum := 0
				for _, p := range parents {
					sum += L.Boxes[p].Attach()
				}
				want = max(next, sum/len(parents)-(b.Attach()-b.Y))
			}
			b.Y = want
			next = b.Y + b.H + 1
		}
	}

	// Channels: each source in a gap gets its own vertical. A source's
	// horizontal crosses every vertical nearer the box that spans its row,
	// so edges going up are ordered top to bottom and edges going down
	// bottom to top, going-up ones first; level ones don't matter.
	channel := map[int]int{}
	for l := range cols {
		s := srcs[l]
		key := map[int][2]int{}
		for _, i := range s {
			sy, sum := L.Boxes[i].Attach(), 0
			for _, c := range children[i] {
				sum += L.Boxes[c].Attach() - sy
			}
			switch {
			case sum < 0:
				key[i] = [2]int{0, sy}
			case sum > 0:
				key[i] = [2]int{1, -sy}
			default:
				key[i] = [2]int{-1, sy}
			}
		}
		sort.SliceStable(s, func(a, b int) bool {
			ka, kb := key[s[a]], key[s[b]]
			if ka[0] != kb[0] {
				return ka[0] < kb[0]
			}
			return ka[1] < kb[1]
		})
		for k, i := range s {
			channel[i] = colX[l] + colW[l] + 1 + k
		}
	}
	for _, chain := range chains {
		e := &Edge{From: chain[0], To: chain[len(chain)-1]}
		for k := 0; k+1 < len(chain); k++ {
			a, b := L.Boxes[chain[k]], L.Boxes[chain[k+1]]
			sx, sy := a.X+a.W, a.Attach()
			if a.dummy {
				e.Points = append(e.Points, Pt{a.X, sy})
			}
			cx := channel[chain[k]]
			tx := b.X - 1
			if b.dummy {
				tx = b.X
			}
			e.Points = append(e.Points, Pt{sx, sy}, Pt{cx, sy}, Pt{cx, b.Attach()}, Pt{tx, b.Attach()})
		}
		L.Edges = append(L.Edges, e)
	}
	for i, b := range L.Boxes {
		L.W = max(L.W, b.X+b.W)
		L.H = max(L.H, b.Y+b.H)
		if !b.dummy {
			L.Real = append(L.Real, i)
		}
	}
	sort.SliceStable(L.Real, func(a, c int) bool {
		ba, bc := L.Boxes[L.Real[a]], L.Boxes[L.Real[c]]
		if ba.Layer != bc.Layer {
			return ba.Layer < bc.Layer
		}
		return ba.Y < bc.Y
	})
	return L
}

// boxLines is a node's text: "Kind", "ns/name" and a detail line (Infisical
// folder, template, pod reason). The status is drawn right-aligned on the
// first line.
func boxLines(n *Node) ([3]string, string) {
	lines := [3]string{n.Kind, n.Ref(), ""}
	if n.Res != nil {
		var parts []string
		for _, t := range n.Res.Templates {
			d := "template"
			switch len(t.Data) {
			case 0:
			case 1:
				d = "template: 1 key"
			default:
				d = fmt.Sprintf("template: %d keys", len(t.Data))
			}
			parts = append(parts, d)
		}
		switch {
		case len(n.Res.Sources) > 0:
			parts = append(parts, n.Res.Sources[0].String())
		case n.Res.Detail != "":
			parts = append(parts, n.Res.Detail)
		}
		lines[2] = printable(strings.Join(parts, " · "))
	} else if n.Pods > 0 && n.Detail != "" {
		lines[2] = n.Detail
	}
	if len(n.Problems) > 0 {
		lines[2] = "⚠ " + n.Problems[0].Text
		if len(n.Problems) > 1 {
			lines[2] = fmt.Sprintf("⚠ %d problems: %s", len(n.Problems), n.Problems[0].Text)
		}
	}
	return lines, n.Status
}

// Cell kinds of a rendered canvas.
const (
	CellEmpty = iota
	CellEdge
	CellArrow
	CellBorder
	CellKind
	CellName
	CellStatus
	CellDetail
	CellProblem
)

// Cell is one character of the rendered chart.
type Cell struct {
	R     rune
	Kind  int
	Box   int   // box index for border/text cells, -1 otherwise
	Edges []int // edges through an edge cell
}

// Render draws the layout into a grid.
func (L *Layout) Render() [][]Cell {
	grid := make([][]Cell, L.H)
	for y := range grid {
		grid[y] = make([]Cell, L.W+1)
		for x := range grid[y] {
			grid[y][x] = Cell{R: ' ', Box: -1}
		}
	}
	// Edges as direction masks, then glyphs.
	const up, down, left, right = 1, 2, 4, 8
	mask := map[Pt]int{}
	owners := map[Pt][]int{}
	arrows := map[Pt]int{}
	for ei, e := range L.Edges {
		for k := 0; k+1 < len(e.Points); k++ {
			a, b := e.Points[k], e.Points[k+1]
			for p := a; ; {
				q := p
				switch {
				case b.X > p.X:
					q.X++
					mask[p] |= right
					mask[q] |= left
				case b.X < p.X:
					q.X--
					mask[p] |= left
					mask[q] |= right
				case b.Y > p.Y:
					q.Y++
					mask[p] |= down
					mask[q] |= up
				case b.Y < p.Y:
					q.Y--
					mask[p] |= up
					mask[q] |= down
				}
				if !contains1(owners[p], ei) {
					owners[p] = append(owners[p], ei)
				}
				if q == p {
					break
				}
				p = q
			}
		}
		end := e.Points[len(e.Points)-1]
		arrows[end] = ei
	}
	glyph := map[int]rune{
		left | right: '─', up | down: '│', down | right: '╭', down | left: '╮', up | right: '╰', up | left: '╯',
		up | down | right: '├', up | down | left: '┤', left | right | down: '┬', left | right | up: '┴', up | down | left | right: '┼',
		left: '─', right: '─', up: '│', down: '│',
	}
	for p, mk := range mask {
		if p.Y < 0 || p.Y >= len(grid) || p.X < 0 || p.X >= len(grid[p.Y]) {
			continue
		}
		grid[p.Y][p.X] = Cell{R: glyph[mk], Kind: CellEdge, Box: -1, Edges: owners[p]}
	}
	for p, ei := range arrows {
		if p.Y >= 0 && p.Y < len(grid) && p.X >= 0 && p.X < len(grid[p.Y]) {
			grid[p.Y][p.X] = Cell{R: '▶', Kind: CellArrow, Box: -1, Edges: []int{ei}}
		}
	}
	for bi, b := range L.Boxes {
		if b.dummy {
			continue
		}
		style := boxStyle(b.Node)
		put := func(x, y int, r rune, kind int) {
			if y >= 0 && y < len(grid) && x >= 0 && x < len(grid[y]) {
				grid[y][x] = Cell{R: r, Kind: kind, Box: bi}
			}
		}
		x0, y0, x1, y1 := b.X, b.Y, b.X+b.W-1, b.Y+b.H-1
		for x := x0 + 1; x < x1; x++ {
			put(x, y0, style[0], CellBorder)
			put(x, y1, style[0], CellBorder)
		}
		for y := y0 + 1; y < y1; y++ {
			put(x0, y, style[1], CellBorder)
			put(x1, y, style[1], CellBorder)
			for x := x0 + 1; x < x1; x++ {
				put(x, y, ' ', CellName)
			}
		}
		put(x0, y0, style[2], CellBorder)
		put(x1, y0, style[3], CellBorder)
		put(x0, y1, style[4], CellBorder)
		put(x1, y1, style[5], CellBorder)
		inner := b.W - 4
		write := func(y int, s string, kind int, from int) {
			for i, r := range []rune(s) {
				put(x0+2+from+i, y, r, kind)
			}
		}
		kind := b.Lines[0]
		status := b.Status
		if status != "" {
			sw := utf8.RuneCountInString(status)
			kind = clip(kind, inner-sw-1)
			write(y0+1, kind, CellKind, 0)
			write(y0+1, status, CellStatus, inner-sw)
		} else {
			write(y0+1, clip(kind, inner), CellKind, 0)
		}
		write(y0+2, clip(b.Lines[1], inner), CellName, 0)
		if b.H > 4 {
			kind := CellDetail
			if len(b.Node.Problems) > 0 {
				kind = CellProblem
			}
			write(y0+3, clip(b.Lines[2], inner), kind, 0)
		}
	}
	return grid
}

// boxStyle picks the border: rounded for Infisical resources, dashed for
// Secrets/ConfigMaps (data, not controllers), double for workloads.
// Order: horizontal, vertical, ┌ ┐ └ ┘.
func boxStyle(n *Node) [6]rune {
	switch {
	case n.Class == ClassResource:
		return [6]rune{'─', '│', '╭', '╮', '╰', '╯'}
	case n.Class == ClassConsumer:
		return [6]rune{'═', '║', '╔', '╗', '╚', '╝'}
	}
	return [6]rune{'┄', '┆', '┌', '┐', '└', '┘'}
}

func clip(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n == 1 {
		return "…"
	}
	return string(r[:n-1]) + "…"
}

func contains1(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// String renders the chart as plain text (tests, docs).
func (L *Layout) String() string {
	var b strings.Builder
	for _, row := range L.Render() {
		var line strings.Builder
		for _, c := range row {
			line.WriteRune(c.R)
		}
		b.WriteString(strings.TrimRight(line.String(), " ") + "\n")
	}
	return b.String()
}

// Mermaid writes the namespace graph as Mermaid flowchart source.
func (g *Graph) Mermaid(namespace string) string {
	L := g.Flow(namespace)
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	id := map[int]string{}
	for n, i := range L.Real {
		bx := L.Boxes[i]
		id[i] = fmt.Sprintf("n%d", n)
		label := bx.Node.Kind + "<br/>" + bx.Node.Ref()
		if bx.Status != "" {
			label += "<br/><i>" + bx.Status + "</i>"
		}
		label = strings.ReplaceAll(label, `"`, "#quot;")
		open, close := "(", ")"
		switch {
		case bx.Node.Class == ClassConsumer:
			open, close = "[[", "]]"
		case bx.Node.Class == ClassData:
			open, close = "[(", ")]"
		}
		fmt.Fprintf(&b, "  %s%s\"%s\"%s\n", id[i], open, label, close)
		switch bx.Node.Health {
		case Failing:
			fmt.Fprintf(&b, "  class %s failing\n", id[i])
		case Pending:
			fmt.Fprintf(&b, "  class %s pending\n", id[i])
		}
	}
	for _, e := range L.Edges {
		fmt.Fprintf(&b, "  %s --> %s\n", id[e.From], id[e.To])
	}
	b.WriteString("  classDef failing stroke:#e5484d,stroke-width:2px\n  classDef pending stroke:#f5a524,stroke-width:2px\n")
	return b.String()
}
