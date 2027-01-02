// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"errors"
	"sync"
)

const (
	// MaxRawPlaces bounds the raw queries that run at the same time on a controller node.
	// It is below the number of live places, so that slow raw queries leave room for the
	// questions over fact kinds.
	MaxRawPlaces = 4
	// MaxRawPlacesOfAccount bounds those of one account, so that it leaves room for others.
	MaxRawPlacesOfAccount = 2
)

var (
	// ErrRawPlacesTaken says that all places for raw queries are taken.
	ErrRawPlacesTaken = errors.New("osquery: all places for raw queries are taken")
	// ErrRawPlacesOfAccountTaken says that the account itself holds all places it may have.
	ErrRawPlacesOfAccountTaken = errors.New("osquery: the account holds all its places for raw queries")
)

// RawPlaces counts the raw queries that run now. The zero value is ready for use.
type RawPlaces struct {
	mu        sync.Mutex
	taken     int
	byAccount map[string]int
}

// Take takes a place for a raw query of the account. The error is
// ErrRawPlacesOfAccountTaken when the account has all of its own places, whatever the
// others have, else ErrRawPlacesTaken when no place is free. The caller gives the place
// back with release; a second call of release does nothing.
func (p *RawPlaces) Take(accountID string) (release func(), err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.byAccount[accountID] >= MaxRawPlacesOfAccount:
		return nil, ErrRawPlacesOfAccountTaken
	case p.taken >= MaxRawPlaces:
		return nil, ErrRawPlacesTaken
	}
	if p.byAccount == nil {
		p.byAccount = map[string]int{}
	}
	p.taken++
	p.byAccount[accountID]++
	return sync.OnceFunc(func() { p.giveBack(accountID) }), nil
}

func (p *RawPlaces) giveBack(accountID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.taken--
	if p.byAccount[accountID]--; p.byAccount[accountID] == 0 {
		delete(p.byAccount, accountID)
	}
}

// Taken returns the number of places that are taken now.
func (p *RawPlaces) Taken() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.taken
}
