package digitimage

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"strings"
	"testing"
)

func decode(t *testing.T, dataURL string) image.Image {
	t.Helper()
	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(dataURL, prefix) {
		t.Fatalf("image is not a png data URL: %.40q", dataURL)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(dataURL, prefix))
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("png: %v", err)
	}
	return img
}

func TestGenerate_Defaults(t *testing.T) {
	d := New(80, 240, 5, 0.7, 80)
	for i := 0; i < 50; i++ {
		id, answer, dataURL, err := d.Generate()
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		if len(id) != idLen {
			t.Fatalf("id %q: length %d, want %d", id, len(id), idLen)
		}
		for _, c := range id {
			if !strings.ContainsRune(idChars, c) {
				t.Fatalf("id %q has character %q outside the alphabet", id, c)
			}
		}
		if len(answer) != 5 {
			t.Fatalf("answer %q: length %d, want 5", answer, len(answer))
		}
		for _, c := range answer {
			if c < '0' || c > '9' {
				t.Fatalf("answer %q has non-digit %q", answer, c)
			}
		}
		b := decode(t, dataURL).Bounds()
		if b.Dx() != 240 || b.Dy() != 80 {
			t.Fatalf("image is %dx%d, want 240x80", b.Dx(), b.Dy())
		}
	}
}

func TestGenerate_CustomParams(t *testing.T) {
	d := New(60, 200, 6, 0.5, 40)
	_, answer, dataURL, err := d.Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(answer) != 6 {
		t.Fatalf("answer %q: length %d, want 6", answer, len(answer))
	}
	b := decode(t, dataURL).Bounds()
	if b.Dx() != 200 || b.Dy() != 60 {
		t.Fatalf("image is %dx%d, want 200x60", b.Dx(), b.Dy())
	}
}

func TestGenerate_AnswersAndIDsVary(t *testing.T) {
	d := New(80, 240, 5, 0.7, 80)
	ids := map[string]bool{}
	answers := map[string]bool{}
	for i := 0; i < 200; i++ {
		id, answer, _, err := d.Generate()
		if err != nil {
			t.Fatal(err)
		}
		ids[id] = true
		answers[answer] = true
	}
	if len(ids) != 200 {
		t.Fatalf("%d distinct ids in 200 draws", len(ids))
	}
	// 200 draws from 10^5 values: a handful of repeats is possible, a
	// constant or tiny set is not.
	if len(answers) < 190 {
		t.Fatalf("only %d distinct answers in 200 draws", len(answers))
	}
}

func TestRandomDigits_Distribution(t *testing.T) {
	s, err := randomDigits(20000)
	if err != nil {
		t.Fatal(err)
	}
	var count [10]int
	for i := 0; i < len(s); i++ {
		count[s[i]-'0']++
	}
	for digit, n := range count {
		if n < 1700 || n > 2300 {
			t.Fatalf("digit %d appeared %d times in 20000 (want about 2000)", digit, n)
		}
	}
}

func TestDraw_Rejects(t *testing.T) {
	d := New(80, 240, 5, 0.7, 80)
	if _, err := d.Draw("12a45"); err == nil {
		t.Error("Draw accepted a non-digit")
	}
	if _, err := New(0, 240, 5, 0.7, 80).Draw("12345"); err == nil {
		t.Error("Draw accepted a zero height")
	}
	if _, err := New(80, 240, 5, 0.7, 300).Draw("12345"); err == nil {
		t.Error("Draw accepted a dot count above 255")
	}
}

func TestDraw_DegenerateParamsDoNotPanic(t *testing.T) {
	for _, d := range []*Driver{
		New(80, 240, 5, 0, 0),
		New(80, 240, 5, 0.7, 1),
		New(10, 10, 9, 0.7, 5),
		New(80, 240, 0, 0.7, 80),
	} {
		if _, _, _, err := d.Generate(); err != nil {
			t.Errorf("%+v: %v", *d, err)
		}
	}
}
