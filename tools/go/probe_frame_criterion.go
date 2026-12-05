package main

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"math"
)

// The windows.06 frame criterion (plan 1.2, M6) judges retained frames by
// what they show, not by their bytes, because the Windows and Linux encoders
// need not agree byte for byte. Both thresholds are starting values: the
// rehearsal measures them and they are fixed before the freeze.
const (
	// probeFrameMinLumaDeviation is the luma standard deviation (0..255) a
	// frame must exceed, so a black, white or one-colour frame fails.
	probeFrameMinLumaDeviation = 4.0
	// probeStillPairMaxDifference is the largest mean absolute difference per
	// RGB channel (0..255) between the same paused screen captured on Linux
	// and on Windows.
	probeStillPairMaxDifference = 8.0
	// probeFrameBlankShare and probeFrameBlankBand catch a blank screen
	// that an overlay lifts above the deviation floor: a frame is also
	// uniform when at least probeFrameBlankShare of its pixels lie within
	// probeFrameBlankBand luma levels of the median. A black screen with an
	// emulator notification, an OSD line or a banner (up to 10 percent of
	// 640x480) has a deviation well above the floor but stays blank here.
	// Eight levels is about twice the luma noise a JPEG adds to a flat field
	// at the capture qualities, so noise alone never lifts a blank frame out
	// of the band, while a game screen (board, menu or dialogue) spreads far
	// more than 10 percent of its pixels beyond eight levels of its median.
	// Both values are provisional (coordinator, 2026-12-05): the rehearsal
	// re-measures them on real Windows frames, and they are fixed before the
	// freeze.
	probeFrameBlankShare = 0.90
	probeFrameBlankBand  = 8
	// probeCaptureGapSeconds is the longest capture time without a usable
	// frame: the sampler's successful-capture gap, and the longest run of
	// uniform frames a Windows soak may hold.
	probeCaptureGapSeconds = 120
)

// errProbeUniformFrame marks a frame that decodes but shows nothing: its luma
// standard deviation is at most probeFrameMinLumaDeviation, or nearly all
// of it lies in a narrow band around the median luma.
var errProbeUniformFrame = errors.New("frame is uniform")

// checkProbeCriterionFrame decodes one retained frame for the windows.06
// criterion. It must be a 640x480 JPEG whose luma standard deviation is
// above probeFrameMinLumaDeviation, with more than 1-probeFrameBlankShare of
// its pixels further than probeFrameBlankBand from the median luma. It
// returns the decoded frame, for a still pair, and the measured deviation. Luma is read from the decoded Y plane
// (or the gray plane of a one-channel JPEG); any other colour model refuses.
func checkProbeCriterionFrame(raw []byte) (image.Image, float64, error) {
	frame, err := jpeg.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, 0, fmt.Errorf("frame is not a decodable JPEG: %w", err)
	}
	bounds := frame.Bounds()
	if bounds.Dx() != 640 || bounds.Dy() != 480 {
		return nil, 0, fmt.Errorf("frame is %dx%d, not 640x480", bounds.Dx(), bounds.Dy())
	}
	var plane []byte
	var stride int
	switch decoded := frame.(type) {
	case *image.YCbCr:
		plane, stride = decoded.Y, decoded.YStride
	case *image.Gray:
		plane, stride = decoded.Pix, decoded.Stride
	default:
		return nil, 0, fmt.Errorf("frame JPEG has an unsupported colour model %T", frame)
	}
	var sum, squares float64
	var histogram [256]int
	for y := range bounds.Dy() {
		for _, value := range plane[y*stride : y*stride+bounds.Dx()] {
			histogram[value]++
			sum += float64(value)
			squares += float64(value) * float64(value)
		}
	}
	pixels := float64(bounds.Dx() * bounds.Dy())
	mean := sum / pixels
	deviation := math.Sqrt(max(0, squares/pixels-mean*mean))
	if deviation <= probeFrameMinLumaDeviation {
		return nil, deviation, fmt.Errorf("%w: luma standard deviation %.2f, above %.0f required", errProbeUniformFrame, deviation, probeFrameMinLumaDeviation)
	}
	median, counted := 0, 0
	for counted*2 < int(pixels) {
		counted += histogram[median]
		median++
	}
	median--
	near := 0
	for value := max(0, median-probeFrameBlankBand); value <= min(255, median+probeFrameBlankBand); value++ {
		near += histogram[value]
	}
	if share := float64(near) / pixels; share >= probeFrameBlankShare {
		return nil, deviation, fmt.Errorf("%w: %.1f percent of the pixels lie within %d luma levels of the median %d", errProbeUniformFrame, share*100, probeFrameBlankBand, median)
	}
	return frame, deviation, nil
}

// probeStillPairDifference compares the same paused screen captured on Linux
// and on Windows, both already admitted by checkProbeCriterionFrame. It
// returns the largest of the three per-channel mean absolute RGB differences
// and refuses when that exceeds probeStillPairMaxDifference. It measures the
// full 640x480 frames, not the 64x48 sample compareProbeFrames uses, and
// limits the worst channel, not one mean over all channels: both choices are
// stricter, since downscaling and averaging across channels hide a local or
// one-channel difference.
func probeStillPairDifference(linux, windows image.Image) (float64, error) {
	if linux.Bounds().Size() != windows.Bounds().Size() {
		return 0, fmt.Errorf("still pair frames differ in size")
	}
	var sums [3]float64
	origin, other := linux.Bounds().Min, windows.Bounds().Min
	size := linux.Bounds().Size()
	for y := range size.Y {
		for x := range size.X {
			a := color.RGBAModel.Convert(linux.At(origin.X+x, origin.Y+y)).(color.RGBA)
			b := color.RGBAModel.Convert(windows.At(other.X+x, other.Y+y)).(color.RGBA)
			for channel, pair := range [3][2]uint8{{a.R, b.R}, {a.G, b.G}, {a.B, b.B}} {
				sums[channel] += math.Abs(float64(pair[0]) - float64(pair[1]))
			}
		}
	}
	difference := max(sums[0], sums[1], sums[2]) / float64(size.X*size.Y)
	if difference > probeStillPairMaxDifference {
		return difference, fmt.Errorf("still pair differs by %.2f per channel, at most %.0f allowed", difference, probeStillPairMaxDifference)
	}
	return difference, nil
}
