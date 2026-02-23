module github.com/cocotyty/sshconf/ssh

go 1.24.2

require (
	github.com/cocotyty/sshconf v0.0.0
	golang.org/x/crypto v0.48.0
)

require golang.org/x/sys v0.41.0 // indirect

replace github.com/cocotyty/sshconf => ..
