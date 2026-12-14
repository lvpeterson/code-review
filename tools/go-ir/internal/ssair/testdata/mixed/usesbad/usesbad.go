package usesbad

import "example.test/mixed/bad"

// Call uses an ill-typed module package.
func Call() int { return bad.Helper() }
