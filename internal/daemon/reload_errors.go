package daemon

type reloadConfigError struct {
	reason string
}

func (failure *reloadConfigError) Error() string {
	return "keeping previous configuration after validation failed: " + failure.reason
}
