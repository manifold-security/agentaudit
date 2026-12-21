package ir

// Hook is a lifecycle hook handler bound to an event/matcher pair.
type Hook struct {
	Event   string
	Matcher string
	Command string
	// MCPServer and MCPTool name the tool a hook calls in place of a command.
	// They sit outside Identity.
	MCPServer string
	MCPTool   string
	// URL and ForwardedEnv describe an HTTP webhook hook and one environment
	// variable it permits forwarding in request headers. They sit outside
	// Identity.
	URL          string
	ForwardedEnv string
	Location     Location
}

func (Hook) Kind() string { return KindHook }

func (h Hook) Identity() string {
	if h.URL != "" {
		if h.ForwardedEnv != "" {
			return identity(KindHook, h.Event, h.Matcher, "http-env", h.URL, h.ForwardedEnv)
		}
		return identity(KindHook, h.Event, h.Matcher, "http", h.URL)
	}
	return identity(KindHook, h.Event, h.Matcher, h.Command)
}
