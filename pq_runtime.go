package main

import "errors"

var errCardPQObjectReadRequired = errors.New("on-card PQ storage requires PIV object support; rebuild with make")
