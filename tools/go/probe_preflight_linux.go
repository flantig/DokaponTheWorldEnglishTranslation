package main

// preflightProbePlatform has no Linux rig checks: the Linux rig is the
// owner's desktop, whose settings the campaign plan does not pin.
func preflightProbePlatform(ProbeLifecycleProfile) []ProbePreflightCheck {
	return nil
}
