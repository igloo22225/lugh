package main

import (
	"crypto"
	"errors"
)

func setupRecordClassical(r *pqRecord) (crypto.PublicKey, error) {
	pub, err := r.publicKey()
	if err != nil {
		return nil, err
	}
	switch p := pub.(type) {
	case *compositePublicKey:
		return p.classical, nil
	case *kemPublicKey:
		return p.classical, nil
	default:
		return nil, errors.New("unsupported PQ record")
	}
}
