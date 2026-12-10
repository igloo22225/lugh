package agent

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	touchNotificationTimeout = 20 * time.Second
	dbusTimeout              = 2 * time.Second
)

var (
	quietNotify       bool
	touchNotification notificationState
)

// The hardware session serializes requests, but the notification can also
// expire in the background. Only clear the notification that expired.
type notificationState struct {
	mu     sync.Mutex
	active chan struct{}
}

// start is a callback so notifications launch only when idle and tests can stub OS dialogs.
func (n *notificationState) show(start func() (func(), error)) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.active != nil {
		return nil
	}
	dismiss, err := start()
	if err != nil {
		return err
	}
	done := make(chan struct{})
	n.active = done
	go func() {
		select {
		case <-done:
		case <-time.After(touchNotificationTimeout):
			n.mu.Lock()
			if n.active == done {
				n.active = nil
			}
			n.mu.Unlock()
		}
		dismiss()
	}()
	return nil
}

func removeNotification() {
	touchNotification.remove()
}

func (n *notificationState) remove() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.active != nil {
		close(n.active)
		n.active = nil
	}
}

func touchNotificationMessage(sc slotConfig) string {
	label := slotDisplayName(sc)
	if sc.Emoji != "" {
		label = sc.Emoji + " " + label
	}
	return fmt.Sprintf(notificationTouchMessage, label)
}

func showNotification(sc slotConfig) error {
	return touchNotification.show(func() (func(), error) {
		return startTouchNotification(sc)
	})
}

func startTouchNotification(sc slotConfig) (func(), error) {
	message := touchNotificationMessage(sc)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		script := "on run argv\n"
		if !quietNotify {
			script += "beep\n"
		}
		script += `display dialog (item 1 of argv) buttons "` + notificationAutoClearButton + `" with title (item 2 of argv)
end run`
		cmd = exec.Command("osascript", "-e", script, "--", message, notificationTouchTitle)
	case "linux":
		powershell, err := exec.LookPath(wslPathToPowershell)
		if err != nil {
			return startDesktopNotification(notificationTouchTitle, message)
		}
		const popup = `$wshShell = New-Object -ComObject WScript.Shell
$options = 0x0 + 0x30 + 0x1000 # OK button + exclamation icon + always-on-top
$wshShell.Popup(%s, 0, %s, $options)`
		cmd = wslGeneratePowershellCmd(powershell, fmt.Sprintf(popup, powershellLiteral(message), powershellLiteral(notificationTouchTitle)))
	default:
		return nil, fmt.Errorf(notificationUnsupportedError, runtime.GOOS)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf(notificationStartError, err)
	}
	return func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()
	}, nil
}

func powershellLiteral(s string) string {
	// PowerShell recognizes curly single quotes as string delimiters, too.
	for _, quote := range []string{"'", "‘", "’", "‚", "‛"} {
		s = strings.ReplaceAll(s, quote, quote+quote)
	}
	return "'" + s + "'"
}

func startDesktopNotification(title, message string) (func(), error) {
	// Keep the same connection for Notify and CloseNotification. Stop the
	// connection deadline once the bus handshake finishes.
	ctx, cancel := context.WithCancel(context.Background())
	deadline := time.AfterFunc(dbusTimeout, cancel)
	conn, err := dbus.ConnectSessionBus(dbus.WithContext(ctx))
	deadline.Stop()
	if err != nil {
		cancel()
		return nil, fmt.Errorf(notificationBusConnectError, err)
	}
	const service = "org.freedesktop.Notifications"
	desktop := conn.Object(service, "/org/freedesktop/Notifications")
	callCtx, finish := context.WithTimeout(ctx, dbusTimeout)
	var id uint32
	err = desktop.CallWithContext(callCtx, service+".Notify", 0,
		notificationApplicationName, uint32(0), "dialog-password", title, message,
		[]string{}, map[string]dbus.Variant{}, int32(touchNotificationTimeout.Milliseconds())).Store(&id)
	finish()
	if err != nil {
		cancel()
		return nil, fmt.Errorf(notificationSendError, err)
	}
	return func() {
		defer cancel()
		closeCtx, finish := context.WithTimeout(ctx, dbusTimeout)
		defer finish()
		if err := desktop.CallWithContext(closeCtx, service+".CloseNotification", 0, id).Err; err != nil {
			log.Println(notificationDismissError, err)
		}
	}, nil
}
