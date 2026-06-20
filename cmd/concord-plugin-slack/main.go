// Command concord-plugin-slack serves the Slack workspace evidence collector for protocol v1.
package main

import (
	"github.com/concord-dev/concord-plugin-slack/internal/slack"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
)

func main() {
	plugin.ServeSimple(slack.New(), slack.ServeOptions()...)
}
