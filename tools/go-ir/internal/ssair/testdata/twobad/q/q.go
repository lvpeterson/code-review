package q

import "example.test/unknownq"

func Bad() string { return unknownq.Do("x") }

func Good() int { return 2 }
