package unknownlib

import "example.test/unknown"

// Bad uses a library that is not available.
func Bad() string { return unknown.Do("x") }

// Good does not.
func Good() int { return 1 + 2 }

func GoodCaller() int { return Good() }
