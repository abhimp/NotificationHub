// Command genicons renders the PWA icons into web/static.
// Run from the repo root: go run ./tools/genicons
package main

import (
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

var (
	blue  = color.NRGBA{0x1f, 0x6f, 0xeb, 0xff}
	white = color.NRGBA{0xff, 0xff, 0xff, 0xff}
)

// bell reports whether (x, y) in unit coordinates is inside the bell glyph.
func bell(x, y float64) bool {
	in := func(cx, cy, r float64) bool { return (x-cx)*(x-cx)+(y-cy)*(y-cy) <= r*r }
	switch {
	case in(0.5, 0.2, 0.045): // knob
		return true
	case y <= 0.44 && in(0.5, 0.44, 0.22): // dome
		return true
	case y > 0.44 && y <= 0.62 && x >= 0.28 && x <= 0.72: // body
		return true
	case y > 0.62 && y <= 0.68: // flared rim
		f := (y - 0.62) / 0.06
		w := 0.22 + 0.06*f
		return math.Abs(x-0.5) <= w
	case in(0.5, 0.74, 0.065): // clapper
		return true
	}
	return false
}

// roundedSquare reports whether (x, y) is inside a rounded square.
func roundedSquare(x, y, r float64) bool {
	dx := math.Max(math.Max(r-x, x-(1-r)), 0)
	dy := math.Max(math.Max(r-y, y-(1-r)), 0)
	return dx*dx+dy*dy <= r*r
}

func render(size int, bg bool, corner, scale float64, fg color.NRGBA) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	const ss = 4 // supersampling per axis
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var bgHits, fgHits int
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/ss) / float64(size)
					y := (float64(py) + (float64(sy)+0.5)/ss) / float64(size)
					inBg := !bg || corner == 0 || roundedSquare(x, y, corner)
					if bg && inBg {
						bgHits++
					}
					gx, gy := 0.5+(x-0.5)/scale, 0.5+(y-0.5)/scale
					if inBg && bell(gx, gy) {
						fgHits++
					}
				}
			}
			n := float64(ss * ss)
			fa, ba := float64(fgHits)/n, float64(bgHits)/n
			var c color.NRGBA
			switch {
			case bg:
				// fg over bg, both partially covering the pixel
				a := ba
				if a > 0 {
					t := fa / a
					c = color.NRGBA{
						uint8(float64(blue.R)*(1-t) + float64(fg.R)*t),
						uint8(float64(blue.G)*(1-t) + float64(fg.G)*t),
						uint8(float64(blue.B)*(1-t) + float64(fg.B)*t),
						uint8(a * 255),
					}
				}
			default:
				c = color.NRGBA{fg.R, fg.G, fg.B, uint8(fa * 255)}
			}
			img.SetNRGBA(px, py, c)
		}
	}
	return img
}

func write(name string, img image.Image) {
	f, err := os.Create(filepath.Join("web", "static", name))
	if err != nil {
		panic(err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		panic(err)
	}
}

func main() {
	write("icon-192.png", render(192, true, 0.22, 1, white))
	write("icon-512.png", render(512, true, 0.22, 1, white))
	write("icon-maskable-512.png", render(512, true, 0, 0.72, white)) // full bleed, glyph in safe zone
	write("apple-touch-icon.png", render(180, true, 0, 1, white))     // iOS applies its own mask
	write("badge-72.png", render(72, false, 0, 1.15, white))          // monochrome status-bar badge
}
