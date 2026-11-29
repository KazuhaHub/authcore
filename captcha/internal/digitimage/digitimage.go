// Copyright 2017 Eric Zhou. All Rights Reserved.
// Copyright 2019 Eric <neochau@gmail.com>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// This file is derived from github.com/mojocn/base64Captcha v1.3.8
// (Apache-2.0; the full licence text is in the LICENSE file at the root of this
// repository).
// Changes: moved into authcore, unexported; the digit bitmaps are kept as they
// were; the digit string and the id still come from crypto/rand, the visual
// noise now from math/rand/v2; out-of-range parameters return an error or are
// clamped instead of panicking.

// Package digitimage draws authcore's digit captcha: a random digit string
// rendered from built-in bitmaps (no font files), skewed, struck through,
// wave-distorted and covered with random circles, then encoded as a PNG data
// URL.
package digitimage

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"math"
	mrand "math/rand/v2"
)

const (
	digitFontWidth     = 11
	digitFontHeight    = 18
	digitFontBlackChar = 1

	idLen = 20
	// idChars is the alphabet of challenge ids (the same one base64Captcha
	// used).
	idChars = "012346789ABCDEFGHJKMNOQRSTUVXYZabcdefghjkmnoqrstuvxyz"

	mimeTypeImage = "image/png"
)

// Driver draws digit captchas of fixed size and noise.
type Driver struct {
	Height   int     // png height in pixels
	Width    int     // png width in pixels
	Length   int     // number of digits in the answer
	MaxSkew  float64 // max absolute skew factor of a single digit
	DotCount int     // number of background circles
}

// New returns a Driver with the given parameters. It returns an error for a
// length of 0 or less (an empty answer would accept an empty guess), a size of
// 0 or less, or a dot count outside 0-255 (the palette index is one byte).
func New(height, width, length int, maxSkew float64, dotCount int) (*Driver, error) {
	d := &Driver{Height: height, Width: width, Length: length, MaxSkew: maxSkew, DotCount: dotCount}
	if err := d.validate(); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *Driver) validate() error {
	if d.Length <= 0 {
		return fmt.Errorf("digitimage: length %d must be positive", d.Length)
	}
	if d.Width <= 0 || d.Height <= 0 {
		return fmt.Errorf("digitimage: bad image size %dx%d", d.Width, d.Height)
	}
	if d.DotCount < 0 || d.DotCount > 255 {
		return fmt.Errorf("digitimage: dot count %d out of range 0-255", d.DotCount)
	}
	return nil
}

// Generate returns a fresh random id, the answer (a string of Length decimal
// digits) and the image of that answer as a "data:image/png;base64,..." URL.
// The id and the digits come from crypto/rand, so neither can be predicted.
func (d *Driver) Generate() (id, answer, dataURL string, err error) {
	if err := d.validate(); err != nil {
		return "", "", "", err
	}
	id, err = randomID()
	if err != nil {
		return "", "", "", err
	}
	answer, err = randomDigits(d.Length)
	if err != nil {
		return "", "", "", err
	}
	dataURL, err = d.Draw(answer)
	if err != nil {
		return "", "", "", err
	}
	return id, answer, dataURL, nil
}

// Draw renders content, which must consist of ASCII digits, and returns it as
// a PNG data URL.
func (d *Driver) Draw(content string) (string, error) {
	digits := make([]byte, len(content))
	for i := 0; i < len(content); i++ {
		if content[i] < '0' || content[i] > '9' {
			return "", fmt.Errorf("digitimage: %q is not a digit", content[i])
		}
		digits[i] = content[i] - '0'
	}
	if d.Width <= 0 || d.Height <= 0 {
		return "", fmt.Errorf("digitimage: bad image size %dx%d", d.Width, d.Height)
	}
	if d.DotCount < 0 || d.DotCount > 255 {
		return "", fmt.Errorf("digitimage: dot count %d out of range 0-255", d.DotCount)
	}

	it := newItem(d.Width, d.Height, d.DotCount, d.MaxSkew)
	it.calculateSizes(d.Width, d.Height, len(digits))
	// Randomly position the captcha inside the image.
	maxx := d.Width - (it.width+it.dotSize)*len(digits) - it.dotSize
	maxy := d.Height - it.height - it.dotSize*2
	border := d.Width / 5
	if d.Width > d.Height {
		border = d.Height / 5
	}
	x := randIntRange(0, maxx-border*2) + border
	y := randIntRange(0, maxy-border*2) + border
	for _, n := range digits {
		it.drawDigit(digitFontData[n], x, y)
		x += it.width + it.dotSize
	}
	it.strikeThrough()
	it.distort(mrand.Float64()*(10-5)+5, mrand.Float64()*(200-100)+100)
	it.fillWithCircles(d.DotCount, it.dotSize)
	return it.encodeB64()
}

// item is the image being drawn.
type item struct {
	width  int
	height int
	*image.Paletted
	dotSize  int
	dotCount int
	maxSkew  float64
}

func newItem(width, height, dotCount int, maxSkew float64) *item {
	return &item{
		width: width, height: height, dotCount: dotCount, maxSkew: maxSkew,
		Paletted: image.NewPaletted(image.Rect(0, 0, width, height), createRandPaletteColors(dotCount)),
	}
}

func createRandPaletteColors(dotCount int) color.Palette {
	p := make([]color.Color, dotCount+1)
	// Transparent color.
	p[0] = color.RGBA{0xFF, 0xFF, 0xFF, 0x00}
	// Primary color.
	prim := color.RGBA{
		uint8(mrand.IntN(129)),
		uint8(mrand.IntN(129)),
		uint8(mrand.IntN(129)),
		0xFF,
	}
	if dotCount == 0 {
		p[0] = prim
		return p
	}
	p[1] = prim
	// Circle colors.
	for i := 2; i <= dotCount; i++ {
		p[i] = randomBrightness(prim, 255)
	}
	return p
}

func (m *item) calculateSizes(width, height, ncount int) {
	// Goal: fit all digits inside the image.
	border := width / 4
	if width > height {
		border = height / 4
	}
	w := float64(width - border*2)
	h := float64(height - border*2)
	// fw takes into account 1-dot spacing between digits.
	fw := float64(digitFontWidth + 1)
	fh := float64(digitFontHeight)
	nc := float64(ncount)
	if nc < 1 {
		nc = 1
	}
	// Width of a single digit taking into account only the image width.
	nw := w / nc
	// Height of a digit from this width.
	nh := nw * fh / fw
	// Digit too high? Fit digits based on height.
	if nh > h {
		nh = h
		nw = fw / fh * nh
	}
	m.dotSize = int(nh / fh)
	if m.dotSize < 1 {
		m.dotSize = 1
	}
	// Make the actual width smaller by 1 dot to account for spacing.
	m.width = int(nw) - m.dotSize
	m.height = int(nh)
}

func (m *item) drawHorizLine(fromX, toX, y int, colorIdx uint8) {
	for x := fromX; x <= toX; x++ {
		m.SetColorIndex(x, y, colorIdx)
	}
}

func (m *item) drawCircle(x, y, radius int, colorIdx uint8) {
	f := 1 - radius
	dfx := 1
	dfy := -2 * radius
	xo := 0
	yo := radius

	m.SetColorIndex(x, y+radius, colorIdx)
	m.SetColorIndex(x, y-radius, colorIdx)
	m.drawHorizLine(x-radius, x+radius, y, colorIdx)

	for xo < yo {
		if f >= 0 {
			yo--
			dfy += 2
			f += dfy
		}
		xo++
		dfx += 2
		f += dfx
		m.drawHorizLine(x-xo, x+xo, y+yo, colorIdx)
		m.drawHorizLine(x-xo, x+xo, y-yo, colorIdx)
		m.drawHorizLine(x-yo, x+yo, y+xo, colorIdx)
		m.drawHorizLine(x-yo, x+yo, y-xo, colorIdx)
	}
}

func (m *item) fillWithCircles(n, maxradius int) {
	maxx := m.Bounds().Max.X
	maxy := m.Bounds().Max.Y
	for i := 0; i < n; i++ {
		colorIdx := uint8(randIntRange(1, m.dotCount-1))
		r := randIntRange(1, maxradius)
		m.drawCircle(randIntRange(r, maxx-r), randIntRange(r, maxy-r), r, colorIdx)
	}
}

func (m *item) strikeThrough() {
	maxx := m.Bounds().Max.X
	maxy := m.Bounds().Max.Y
	y := randIntRange(maxy/3, maxy-maxy/3)
	amplitude := randFloat64Range(5, 20)
	period := randFloat64Range(80, 180)
	dx := 2.0 * math.Pi / period
	for x := 0; x < maxx; x++ {
		xo := amplitude * math.Cos(float64(y)*dx)
		yo := amplitude * math.Sin(float64(x)*dx)
		for yn := 0; yn < m.dotSize; yn++ {
			r := randIntRange(0, m.dotSize)
			m.drawCircle(x+int(xo), y+int(yo)+(yn*m.dotSize), r/2, 1)
		}
	}
}

func (m *item) drawDigit(digit []byte, x, y int) {
	skf := randFloat64Range(-m.maxSkew, m.maxSkew)
	xs := float64(x)
	r := m.dotSize / 2
	y += randIntRange(-r, r)
	for yo := 0; yo < digitFontHeight; yo++ {
		for xo := 0; xo < digitFontWidth; xo++ {
			if digit[yo*digitFontWidth+xo] != digitFontBlackChar {
				continue
			}
			m.drawCircle(x+xo*m.dotSize, y+yo*m.dotSize, r, 1)
		}
		xs += skf
		x = int(xs)
	}
}

func (m *item) distort(amplude float64, period float64) {
	w := m.Bounds().Max.X
	h := m.Bounds().Max.Y

	oldm := m.Paletted
	newm := image.NewPaletted(image.Rect(0, 0, w, h), oldm.Palette)

	dx := 2.0 * math.Pi / period
	for x := 0; x < w; x++ {
		for y := 0; y < h; y++ {
			xo := amplude * math.Sin(float64(y)*dx)
			yo := amplude * math.Cos(float64(x)*dx)
			newm.SetColorIndex(x, y, oldm.ColorIndexAt(x+int(xo), y+int(yo)))
		}
	}
	m.Paletted = newm
}

func randomBrightness(c color.RGBA, limit uint8) color.RGBA {
	minc := min(c.R, c.G, c.B)
	maxc := max(c.R, c.G, c.B)
	if maxc > limit {
		return c
	}
	n := randIntRange(0, int(limit-maxc)) - int(minc)
	return color.RGBA{
		uint8(int(c.R) + n),
		uint8(int(c.G) + n),
		uint8(int(c.B) + n),
		c.A,
	}
}

// encodeB64 encodes the image as a PNG data URL.
func (m *item) encodeB64() (string, error) {
	var buf bytes.Buffer
	if err := png.Encode(&buf, m.Paletted); err != nil {
		return "", fmt.Errorf("digitimage: encode png: %w", err)
	}
	return fmt.Sprintf("data:%s;base64,%s", mimeTypeImage, base64.StdEncoding.EncodeToString(buf.Bytes())), nil
}

// randIntRange returns a random int in [from, to), or from when the range is
// empty.
func randIntRange(from, to int) int {
	if to-from <= 0 {
		return from
	}
	return mrand.IntN(to-from) + from
}

func randFloat64Range(from, to float64) float64 {
	return mrand.Float64()*(to-from) + from
}

// randomID returns a random id of idLen characters from idChars, drawn from
// crypto/rand.
func randomID() (string, error) {
	b, err := randomBytesMod(idLen, byte(len(idChars)))
	if err != nil {
		return "", err
	}
	for i, c := range b {
		b[i] = idChars[c]
	}
	return string(b), nil
}

// randomDigits returns length random decimal digits as a string, drawn from
// crypto/rand without modulo bias.
func randomDigits(length int) (string, error) {
	b, err := randomBytesMod(length, 10)
	if err != nil {
		return "", err
	}
	for i, c := range b {
		b[i] = c + '0'
	}
	return string(b), nil
}

// randomBytesMod returns length bytes, each uniformly random in [0, mod),
// read from crypto/rand. Bytes that would bias the modulo are skipped.
func randomBytesMod(length int, mod byte) ([]byte, error) {
	if length <= 0 {
		return nil, nil
	}
	maxrb := 255 - byte(256%int(mod))
	b := make([]byte, length)
	i := 0
	for {
		r := make([]byte, length+length/4+1)
		if _, err := io.ReadFull(rand.Reader, r); err != nil {
			return nil, fmt.Errorf("digitimage: read random source: %w", err)
		}
		for _, c := range r {
			if c > maxrb {
				continue
			}
			b[i] = c % mod
			i++
			if i == length {
				return b, nil
			}
		}
	}
}
