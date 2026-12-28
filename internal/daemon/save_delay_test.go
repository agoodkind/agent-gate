package daemon

// Tests read the audit file directly after an answer. A test of the background
// save sets its own delay.
func init() {
	callSaveDelay = 0
}
