package p

import "example.test/unknownp"

func Bad() string { return unknownp.Do("x") }

func Good() int { return 1 }
