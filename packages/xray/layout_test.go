package xray

import (
	"strings"
	"testing"
)

func boxOf(t *testing.T, L *Layout, kind, ref string) *Box {
	t.Helper()
	for _, i := range L.Real {
		if b := L.Boxes[i]; b.Node.Kind == kind && b.Node.Ref() == ref {
			return b
		}
	}
	t.Fatalf("no box %s %s", kind, ref)
	return nil
}

// edgeCells walks the polylines.
func edgeCells(L *Layout) map[Pt]bool {
	out := map[Pt]bool{}
	for _, e := range L.Edges {
		for k := 0; k+1 < len(e.Points); k++ {
			a, b := e.Points[k], e.Points[k+1]
			if a.X != b.X && a.Y != b.Y {
				panic("diagonal segment")
			}
			for p := a; ; {
				out[p] = true
				if p == b {
					break
				}
				switch {
				case b.X > p.X:
					p.X++
				case b.X < p.X:
					p.X--
				case b.Y > p.Y:
					p.Y++
				default:
					p.Y--
				}
			}
		}
	}
	return out
}

func TestFlowLayout(t *testing.T) {
	g, _ := demoGraph(t)
	L := g.Flow("api")
	t.Log("\n" + L.String())

	// Brandon's chain reads left to right on one row.
	chain := []*Box{
		boxOf(t, L, "Connection", "infisical-system/infisical"),
		boxOf(t, L, "Auth", "api/infisical-auth"),
		boxOf(t, L, "StaticSecret", "api/api-gateway-env"),
		boxOf(t, L, "Secret", "api/api-gateway-env"),
		boxOf(t, L, "ExternalSecret", "api/gateway-config"),
		boxOf(t, L, "Secret", "api/gateway-config"),
	}
	for i := 1; i < len(chain); i++ {
		if chain[i].Layer != chain[i-1].Layer+1 || chain[i].X <= chain[i-1].X+chain[i-1].W {
			t.Errorf("%s is not right of %s", chain[i].Node.Key, chain[i-1].Node.Key)
		}
		if chain[i].Attach() != chain[0].Attach() {
			t.Errorf("%s at row %d, chain at %d", chain[i].Node.Key, chain[i].Attach(), chain[0].Attach())
		}
	}
	gw := boxOf(t, L, "Deployment", "api/gateway")
	if gw.Layer <= chain[len(chain)-1].Layer {
		t.Error("the Deployment must come after the Secret it uses")
	}

	// Boxes don't overlap and no edge runs through a box.
	cells := edgeCells(L)
	for _, i := range L.Real {
		a := L.Boxes[i]
		for _, j := range L.Real {
			b := L.Boxes[j]
			if i < j && a.X < b.X+b.W && b.X < a.X+a.W && a.Y < b.Y+b.H && b.Y < a.Y+a.H {
				t.Errorf("%s overlaps %s", a.Node.Key, b.Node.Key)
			}
		}
		for p := range cells {
			if p.X >= a.X && p.X < a.X+a.W && p.Y >= a.Y && p.Y < a.Y+a.H {
				t.Errorf("edge through %s at %v", a.Node.Key, p)
				break
			}
		}
	}
	// Every graph edge in scope is drawn, ending in an arrow at its target.
	if len(L.Edges) < 20 {
		t.Fatalf("edges = %d", len(L.Edges))
	}
	grid := L.Render()
	for _, e := range L.Edges {
		end := e.Points[len(e.Points)-1]
		to := L.Boxes[e.To]
		if end.X != to.X-1 || end.Y != to.Attach() || grid[end.Y][end.X].R != '▶' {
			t.Errorf("edge into %s ends at %v (%q)", to.Node.Key, end, grid[end.Y][end.X].R)
		}
	}
	txt := L.String()
	for _, want := range []string{"│ Connection", "ready │──────▶│ Auth", "┆ Secret", "║ Deployment", "CrashLoopBackOff", "template: 2 keys"} {
		if !strings.Contains(txt, want) {
			t.Errorf("chart lacks %q", want)
		}
	}
}

func TestMermaid(t *testing.T) {
	g, _ := demoGraph(t)
	m := g.Mermaid("api")
	L := g.Flow("api")
	if !strings.HasPrefix(m, "flowchart LR\n") || strings.Count(m, " --> ") != len(L.Edges) {
		t.Fatalf("mermaid:\n%s", m)
	}
	for _, want := range []string{`("Connection<br/>infisical-system/infisical<br/><i>ready</i>")`, `[("Secret<br/>api/api-gateway-env")]`,
		`[["Deployment<br/>api/worker<br/><i>0/1 ready</i>"]]`, "classDef failing"} {
		if !strings.Contains(m, want) {
			t.Errorf("mermaid lacks %s", want)
		}
	}
	if !strings.Contains(m, "class n") || !strings.Contains(m, " failing\n") {
		t.Error("failing worker not classed")
	}
}
