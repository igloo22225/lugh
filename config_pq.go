package main

func supportsAutomaticPQPlacement(algorithm string) bool {
	switch algorithm {
	case KeyAlgoMLDSA44ED25519, KeyAlgoMLKEM768X25519, KeyAlgoMLKEM768:
		return true
	default:
		return false
	}
}
