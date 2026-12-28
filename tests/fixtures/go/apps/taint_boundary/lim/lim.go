package lim

import "example.test/private/bus"

var last string

func Current() string { bus.Publish("x"); return last }
