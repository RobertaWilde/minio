//go:build !race

package querynorm

// raceDetectorEnabled is false in ordinary test builds.
const raceDetectorEnabled = false
