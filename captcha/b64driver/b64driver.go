// Package b64driver plugs github.com/mojocn/base64Captcha's drivers into
// captcha.ImageGenerator.
//
// It is opt-in on purpose. The captcha package draws its default digit image
// from built-in bitmaps and does not import base64Captcha. This package does,
// and base64Captcha embeds about 5.6 MB of font files (fonts/*.ttf and a
// .ttc), nine of which ship with no licence. Importing b64driver therefore
// links those fonts into your binary and makes you their redistributor; only
// import it if you need the arithmetic, Chinese-character, alphanumeric or
// audio drivers and accept that.
package b64driver

import (
	base64Captcha "github.com/mojocn/base64Captcha"

	"github.com/KazuhaHub/authcore/captcha"
)

// WithDriver replaces the ImageGenerator's driver with a base64Captcha one,
// e.g. base64Captcha.NewDriverMath or NewDriverChinese. The driver's own
// GenerateIdQuestionAnswer supplies the id and the answer, so its randomness
// is base64Captcha's.
func WithDriver(driver base64Captcha.Driver) captcha.Option {
	return captcha.WithChallengeSource(func() (id, answer, image string, err error) {
		id, question, answer := driver.GenerateIdQuestionAnswer()
		item, err := driver.DrawCaptcha(question)
		if err != nil {
			return "", "", "", err
		}
		return id, answer, item.EncodeB64string(), nil
	})
}
