// Package captcha issues and checks self-hosted image captcha challenges.
//
// It draws a digit-image captcha behind two small, pluggable interfaces —
// Generator and Store — instead of building a challenge/response scheme from
// scratch. The digit image is drawn by this module itself from built-in
// bitmaps (ported from github.com/mojocn/base64Captcha's digit driver, see
// the NOTICE file); this package does not import base64Captcha and embeds no
// font files. A caller that wants base64Captcha's arithmetic, Chinese-character
// or audio drivers can opt in through the captcha/b64driver subpackage, which
// does import it and so embeds its fonts, some of which carry no licence. The package knows nothing about who
// is solving a challenge: a caller that needs to bind a challenge to a
// request, a session or a rate-limit key does so on its own side, by holding
// on to the opaque Challenge.ID it gets back from Generate. This package only
// ever sees ids and answers.
//
// A challenge is single-use: once Verify has been called for an id, that id
// can never be verified again, whether the answer was right or wrong. This is
// what makes a captcha resistant to being brute-forced — an attacker gets
// exactly one guess per issued challenge, not unlimited guesses against one
// image.
//
// This file covers only "generate an id and an image" / "check an id and an
// answer" — the self-hosted image captcha. Verifying a third-party token
// captcha (Cloudflare Turnstile, Google reCAPTCHA, hCaptcha) is a different
// mechanism — an HTTP call to that provider's siteverify endpoint, plus
// hostname pinning against the result — and lives alongside this in
// token.go, as TokenVerifier. Turnstile and reCAPTCHA v3 also echo back the
// widget's action (Turnstile additionally echoes cdata), and the providers'
// guidance is to validate them server-side; TokenVerifier.VerifyExpect does
// that, failing closed when an expected value is missing. The image captcha
// and the token verifier share a package because they are both "captcha
// verification" from a caller's point of view, but neither depends
// on the other's types.
package captcha

import (
	"errors"
	"fmt"

	"github.com/KazuhaHub/authcore/captcha/internal/digitimage"
)

// Challenge is an issued, unsolved captcha: an opaque id and a ready-to-embed
// image. It carries no information about who requested it or what it will be
// used for.
type Challenge struct {
	// ID identifies this challenge to a later Verify call. Treat it as
	// opaque; its format is not part of this package's API.
	ID string
	// Image is a "data:image/...;base64,..." URL, ready for an <img src>.
	Image string
}

// Generator issues challenges and checks answers against them.
//
// Implementations must make Verify single-use: once an id has been checked —
// whether the answer was correct or not — a later call with the same id must
// return false. Implementations must also be safe for concurrent use, since a
// captcha is typically issued and verified from concurrent HTTP handlers.
type Generator interface {
	// Generate creates and stores a new challenge.
	Generate() (Challenge, error)
	// Verify reports whether answer is correct for the challenge identified
	// by id. It consumes the challenge: a repeat call with the same id
	// always returns false afterward, regardless of the answer given either
	// time. An empty id or answer is always false and never touches the
	// store.
	Verify(id, answer string) bool
}

// driverParams are the digit-image driver's tuning knobs, exposed only
// through WithDriverParams so the zero value of ImageGenerator is never used
// directly.
type driverParams struct {
	height, width, length int
	maxSkew               float64
	dotCount              int
}

// defaultDriverParams matches the digit captcha both source projects issued:
// a 5-digit code (digits avoid the 0/O and 1/l ambiguity letters have) drawn
// at 80x240 with a 0.7 max skew and 80 background dots.
var defaultDriverParams = driverParams{height: 80, width: 240, length: 5, maxSkew: 0.7, dotCount: 80}

// Option configures an ImageGenerator.
type Option func(*imageGeneratorConfig)

// source produces one challenge: a fresh id, the answer to store under it and
// the image to show. Every call must return an unpredictable answer.
type source func() (id, answer, image string, err error)

type imageGeneratorConfig struct {
	source source
}

// digitSource builds the default source. Parameters the generator rejects
// (a length of 0 or less, a size of 0 or less, a dot count outside 0-255) make
// every Generate call return that error, since an Option cannot fail.
func digitSource(p driverParams) source {
	d, err := digitimage.New(p.height, p.width, p.length, p.maxSkew, p.dotCount)
	if err != nil {
		return func() (string, string, string, error) { return "", "", "", err }
	}
	return d.Generate
}

// WithDriverParams overrides the digit-image driver's size and noise
// parameters. Unset, an ImageGenerator draws the same 80x240, 5-digit,
// 0.7-skew, 80-dot image both source projects used.
func WithDriverParams(height, width, length int, maxSkew float64, dotCount int) Option {
	return func(c *imageGeneratorConfig) {
		c.source = digitSource(driverParams{height, width, length, maxSkew, dotCount})
	}
}

// WithChallengeSource replaces the challenge source entirely; a nil src keeps
// the default digit source. Each call of src must return a fresh id, the answer to store under that id, and the
// image as a "data:image/...;base64,..." URL; the answer must be
// unpredictable (draw it from crypto/rand), since anyone who can guess it
// defeats the captcha. It exists so that other packages can plug in drivers
// without this package importing them: captcha/b64driver adapts
// base64Captcha's drivers through it.
func WithChallengeSource(src func() (id, answer, image string, err error)) Option {
	return func(c *imageGeneratorConfig) { c.source = src }
}

// ImageGenerator is the default Generator: a self-hosted, drawn image
// captcha with no external calls. Zero external calls also means it works
// unchanged behind a network that cannot reach a third-party captcha
// provider.
type ImageGenerator struct {
	source source
	store  Store
}

var _ Generator = (*ImageGenerator)(nil)

// NewImageGenerator builds an ImageGenerator over store. A nil store is
// replaced with DefaultMemoryStore(), a TTL- and capacity-bounded in-process
// store; pass a different Store (e.g. a Redis-backed one) to share challenges
// across multiple instances of a caller's service.
func NewImageGenerator(store Store, opts ...Option) *ImageGenerator {
	if store == nil {
		store = DefaultMemoryStore()
	}
	cfg := imageGeneratorConfig{source: digitSource(defaultDriverParams)}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.source == nil {
		cfg.source = digitSource(defaultDriverParams)
	}
	return &ImageGenerator{source: cfg.source, store: store}
}

// Generate implements Generator. Each call draws a fresh image and id. The
// default digit source draws the id and the answer from crypto/rand; that is
// guaranteed only for the default source. A custom source (WithChallengeSource,
// b64driver.WithDriver) brings its own randomness, and Generate cannot check
// it, apart from refusing an empty id or an empty answer.
func (g *ImageGenerator) Generate() (Challenge, error) {
	id, answer, image, err := g.source()
	if err != nil {
		return Challenge{}, fmt.Errorf("captcha: generate: %w", err)
	}
	if id == "" || answer == "" {
		return Challenge{}, errors.New("captcha: generate: challenge source returned an empty id or answer")
	}
	if err := g.store.Set(id, answer); err != nil {
		return Challenge{}, fmt.Errorf("captcha: generate: %w", err)
	}
	return Challenge{ID: id, Image: image}, nil
}

// Verify implements Generator.
func (g *ImageGenerator) Verify(id, answer string) bool {
	if id == "" || answer == "" {
		return false
	}
	// clear=true: the challenge is consumed by this call, correct or not, so
	// it can never be checked a second time.
	return g.store.Verify(id, answer, true)
}
