package ir

// Hook is a lifecycle hook handler bound to an event/matcher pair.
type Hook struct {
	Event   string
	Matcher string
	Command string
	// Args holds exec-form arguments when a command hook spawns its command
	// directly without a shell. It sits outside Identity.
	Args []string
	// MCPServer and MCPTool name the tool a hook calls in place of a command.
	// They sit outside Identity.
	MCPServer string
	MCPTool   string
	// URL, URLDigest, and ForwardedEnv describe an HTTP webhook hook and one
	// environment variable it permits forwarding in request headers.
	URL          string
	URLDigest    string
	ForwardedEnv string
	Location     Location
}

func (Hook) Kind() string { return KindHook }

func (h Hook) Identity() string {
	if h.URL != "" {
		dest := h.URLDigest
		if dest == "" {
			dest = h.URL
		}
		if h.ForwardedEnv != "" {
			return identity(KindHook, h.Event, h.Matcher, "http-env", dest, h.ForwardedEnv)
		}
		return identity(KindHook, h.Event, h.Matcher, "http", dest)
	}
	return identity(KindHook, h.Event, h.Matcher, h.Command)
}
