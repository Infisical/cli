package xray

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"
	"time"
)

func TestSVG(t *testing.T) {
	g, _ := inspect(t, NewDemo(time.Now()), "web")
	svg := g.Flow("web").SVG("prod-eks / web")
	// Well-formed XML.
	d := xml.NewDecoder(strings.NewReader(svg))
	for {
		if _, err := d.Token(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("invalid SVG: %v\n%s", err, svg)
		}
	}
	for _, want := range []string{"<svg ", "marker-end=\"url(#arrow)\"", "stroke-dasharray", "web/checkout-env", "storefront", "no Infisical resource writes it", "prod-eks / web"} {
		if !strings.Contains(svg, want) {
			t.Errorf("svg lacks %q", want)
		}
	}
}
