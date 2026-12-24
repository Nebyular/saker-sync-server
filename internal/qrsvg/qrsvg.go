// Package qrsvg renders QR codes as inline SVG (one path, no styles), so the
// admin pages need no images or scripts for them.
package qrsvg

import (
	"fmt"
	"html/template"
	"strings"

	"rsc.io/qr"
)

// SVG returns an SVG QR code for text with a 4-module quiet zone, and an accessible label.
func SVG(text, label string) (template.HTML, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}
	n := code.Size + 8
	var d strings.Builder
	for y := 0; y < code.Size; y++ {
		for x := 0; x < code.Size; x++ {
			if code.Black(x, y) {
				fmt.Fprintf(&d, "M%d %dh1v1h-1z", x+4, y+4)
			}
		}
	}
	svg := fmt.Sprintf(`<svg class="qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" role="img" aria-label="%s" shape-rendering="crispEdges"><rect class="qr-bg" width="%d" height="%d"/><path class="qr-fg" d="%s"/></svg>`,
		n, n, template.HTMLEscapeString(label), n, n, d.String())
	return template.HTML(svg), nil // built only from numbers and an escaped label
}
