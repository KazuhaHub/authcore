package digitimage

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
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
	d := mustNew(t, 80, 240, 5, 0.7, 80)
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
	d := mustNew(t, 60, 200, 6, 0.5, 40)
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
	d := mustNew(t, 80, 240, 5, 0.7, 80)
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

func TestNew_Rejects(t *testing.T) {
	for name, args := range map[string][5]float64{
		"zero length":     {80, 240, 0, 0.7, 80},
		"negative length": {80, 240, -1, 0.7, 80},
		"zero height":     {0, 240, 5, 0.7, 80},
		"zero width":      {80, 0, 5, 0.7, 80},
		"dots above 255":  {80, 240, 5, 0.7, 300},
		"negative dots":   {80, 240, 5, 0.7, -1},
	} {
		if d, err := New(int(args[0]), int(args[1]), int(args[2]), args[3], int(args[4])); err == nil {
			t.Errorf("%s: New accepted it: %+v", name, *d)
		}
	}
}

func TestDraw_RejectsNonDigit(t *testing.T) {
	d := mustNew(t, 80, 240, 5, 0.7, 80)
	if _, err := d.Draw("12a45"); err == nil {
		t.Error("Draw accepted a non-digit")
	}
}

func TestGenerate_DegenerateParamsDoNotPanic(t *testing.T) {
	for _, d := range []*Driver{
		mustNew(t, 80, 240, 5, 0, 0),
		mustNew(t, 80, 240, 5, 0.7, 1),
		mustNew(t, 10, 10, 9, 0.7, 5),
	} {
		if _, _, _, err := d.Generate(); err != nil {
			t.Errorf("%+v: %v", *d, err)
		}
	}
}

// pngChunks lists the chunk types of a PNG file in order.
func pngChunks(t *testing.T, raw []byte) []string {
	t.Helper()
	if len(raw) < 8 || string(raw[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatal("not a png")
	}
	var types []string
	for p := raw[8:]; len(p) >= 12; {
		n := int(binary.BigEndian.Uint32(p[:4]))
		if len(p) < 12+n {
			t.Fatal("truncated png chunk")
		}
		types = append(types, string(p[4:8]))
		p = p[12+n:]
	}
	return types
}

func TestGenerate_PNGHasNoTextChunks(t *testing.T) {
	d := mustNew(t, 80, 240, 5, 0.7, 80)
	_, answer, dataURL, err := d.Generate()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(dataURL, "data:image/png;base64,"))
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range pngChunks(t, raw) {
		switch typ {
		case "IHDR", "PLTE", "tRNS", "IDAT", "IEND":
		default:
			t.Errorf("unexpected png chunk %q (text and ancillary chunks could leak the answer)", typ)
		}
	}
	if bytes.Contains(raw, []byte(answer)) {
		t.Error("the answer appears in the png bytes")
	}
}

func TestGenerate_AnswerNotInID(t *testing.T) {
	d := mustNew(t, 80, 240, 5, 0.7, 80)
	for i := 0; i < 100; i++ {
		id, answer, dataURL, err := d.Generate()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(id, answer) {
			t.Fatalf("id %q contains the answer %q", id, answer)
		}
		if strings.Contains(dataURL, answer) {
			t.Fatalf("the data URL contains the answer %q", answer)
		}
	}
}

func mustNew(t *testing.T, height, width, length int, maxSkew float64, dotCount int) *Driver {
	t.Helper()
	d, err := New(height, width, length, maxSkew, dotCount)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
