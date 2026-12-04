package main

import (
	"testing"
	"time"
)

func TestNotificationCanBeReplacedWhileDismissing(t *testing.T) {
	var state notificationState
	firstDismissed := make(chan struct{})
	finishDismissal := make(chan struct{})
	t.Cleanup(func() { close(finishDismissal) })
	if err := state.show(func() (func(), error) {
		return func() {
			close(firstDismissed)
			<-finishDismissal
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	state.remove()
	state.remove()
	select {
	case <-firstDismissed:
	case <-time.After(time.Second):
		t.Fatal("the first notification was not dismissed")
	}

	replacementDismissed := make(chan struct{})
	if err := state.show(func() (func(), error) {
		return func() { close(replacementDismissed) }, nil
	}); err != nil {
		t.Fatal(err)
	}
	state.remove()
	select {
	case <-replacementDismissed:
	case <-time.After(time.Second):
		t.Fatal("the replacement notification was not dismissed")
	}
}
