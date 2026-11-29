package b64driver_test

import (
	"strings"
	"testing"

	base64Captcha "github.com/mojocn/base64Captcha"

	"github.com/KazuhaHub/authcore/captcha"
	"github.com/KazuhaHub/authcore/captcha/b64driver"
)

func TestWithDriver_Math(t *testing.T) {
	store := captcha.NewMemoryStore(0, 0)
	gen := captcha.NewImageGenerator(store, b64driver.WithDriver(base64Captcha.NewDriverMath(80, 240, 0, 0, nil, nil, nil)))

	ch, err := gen.Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.HasPrefix(ch.Image, "data:image/png;base64,") {
		t.Fatalf("image is not a png data URL: %.40q", ch.Image)
	}
	answer := store.Get(ch.ID, false)
	if answer == "" {
		t.Fatal("no answer stored")
	}
	if gen.Verify(ch.ID, "definitely-wrong") {
		t.Fatal("wrong answer verified")
	}
	if gen.Verify(ch.ID, answer) {
		t.Fatal("challenge was not consumed by the wrong guess")
	}
}

func TestWithDriver_Digit(t *testing.T) {
	store := captcha.NewMemoryStore(0, 0)
	gen := captcha.NewImageGenerator(store, b64driver.WithDriver(base64Captcha.DefaultDriverDigit))
	ch, err := gen.Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !gen.Verify(ch.ID, store.Get(ch.ID, false)) {
		t.Fatal("correct answer rejected")
	}
}
